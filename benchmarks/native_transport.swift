// Native TCP and QUIC loopback benchmark for macOS 15+. Built by transport.py.
import CryptoKit
import Foundation
import Network
import Security

func fail(_ reason: String) -> Never {
    FileHandle.standardError.write(Data(("transport benchmark: " + reason + "\n").utf8))
    exit(1)
}

func now() -> Double {
    Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000
}

func cpu() -> Double {
    var ts = timespec()
    guard clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0 else {
        fail("process CPU clock unavailable")
    }
    return Double(ts.tv_sec) * 1000 + Double(ts.tv_nsec) / 1_000_000
}

@available(macOS 15.0, *)
func createIdentity(_ file: String) -> (sec_identity_t, Data) {
    let p12 = try! Data(contentsOf: URL(fileURLWithPath: file))
    let options: [String: Any] = [
        kSecImportExportPassphrase as String: "loopback",
        kSecImportToMemoryOnly as String: true
    ]
    var items: CFArray?
    let status = SecPKCS12Import(p12 as CFData, options as CFDictionary, &items)
    guard status == errSecSuccess, let item = (items as? [[String: Any]])?.first else {
        fail("identity import failed: \(status)")
    }
    let identity = item[kSecImportItemIdentity as String] as! SecIdentity
    var certificate: SecCertificate?
    guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess,
          let leaf = certificate, let local = sec_identity_create(identity) else {
        fail("identity setup failed")
    }
    return (local, SecCertificateCopyData(leaf) as Data)
}

@available(macOS 15.0, *)
final class Trial {
    let queue = DispatchQueue(label: "team-workers.transport-benchmark")
    let loopback = NWEndpoint.Host.ipv4(.loopback)
    let input: Data?
    let source: FileHandle?
    let destination: FileHandle?
    let size: Int
    var received = 0
    let chunk: Int
    let identity: (sec_identity_t, Data)?
    var listener: NWListener!
    var sender: NWConnection!
    // Network.framework may deliver a QUIC control connection before the
    // bidirectional data stream. Keep both alive, read a single payload.
    var incoming: [NWConnection] = []
    var stream: NWConnection?
    var output = Data()
    var started = 0.0
    var ready = 0.0
    var cpuStart = 0.0

    init(_ args: [String]) {
        let url = URL(fileURLWithPath: args[2])
        if args[1].hasSuffix("-file") {
            input = nil
            source = try! FileHandle(forReadingFrom: url)
            size = Int(try! source!.seekToEnd())
            try! source!.seek(toOffset: 0)
            // Exclusive creation in the per-trial working directory.
            let fd = open("received", O_RDWR | O_CREAT | O_EXCL, 0o600)
            guard fd >= 0 else { fail("cannot create destination") }
            destination = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        } else {
            let data = try! Data(contentsOf: url)
            input = data
            size = data.count
            source = nil
            destination = nil
        }
        chunk = Int(args[4])!
        identity = args[1].hasPrefix("quic") ? createIdentity(args[3]) : nil
    }

    func parameters(server: Bool) -> NWParameters {
        let params: NWParameters
        if let (local, pinned) = identity {
            let options = NWProtocolQUIC.Options(alpn: ["tw-loopback"])
            options.initialMaxData = 4 * 1024 * 1024
            options.initialMaxStreamDataBidirectionalLocal = options.initialMaxData
            options.initialMaxStreamDataBidirectionalRemote = options.initialMaxData
            if server {
                sec_protocol_options_set_local_identity(options.securityProtocolOptions, local)
            } else {
                sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, peer, done in
                    let trust = sec_trust_copy_ref(peer).takeRetainedValue()
                    let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
                    done(chain?.first.map { SecCertificateCopyData($0) as Data } == pinned)
                }, queue)
            }
            params = NWParameters(quic: options)
        } else {
            params = NWParameters.tcp
        }
        params.requiredInterfaceType = .loopback
        if server {
            params.requiredLocalEndpoint = .hostPort(host: loopback, port: .any)
        }
        return params
    }

    func start() throws {
        listener = try NWListener(using: parameters(server: true))
        listener.newConnectionHandler = { connection in
            if self.incoming.count >= 2 { connection.cancel(); return }
            self.incoming.append(connection)
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: self.receive(connection)
                case .failed(let e): fail("receiver: \(e)")
                default: break
                }
            }
            connection.start(queue: self.queue)
        }
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: self.begin()
            case .failed(let e), .waiting(let e): fail("listener: \(e)")
            default: break
            }
        }
        listener.start(queue: queue)
    }

    func begin() {
        let client = NWConnection(host: loopback, port: listener.port!, using: parameters(server: false))
        sender = client
        client.stateUpdateHandler = { state in
            switch state {
            case .ready:
                self.cpuStart = cpu()
                self.ready = now()
                self.send(0)
            case .waiting(let e), .failed(let e): fail("sender: \(e)")
            default: break
            }
        }
        started = now()
        client.start(queue: queue)
    }

    func send(_ offset: Int) {
        let end = min(offset + chunk, size)
        let block: Data
        if let file = source {
            guard let data = try? file.read(upToCount: end - offset), data.count == end - offset
            else { fail("source truncated") }
            block = data
        } else {
            block = input!.subdata(in: offset..<end)
        }
        sender.send(content: block, contentContext: .defaultStream,
                    isComplete: end == size, completion: .contentProcessed { error in
            if let error { fail("send: \(error)") }
            if end < self.size { self.send(end) }
        })
    }

    func receive(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: chunk) { data, _, complete, error in
            if let error { fail("receive: \(error)") }
            if let data, !data.isEmpty {
                if let stream = self.stream, stream !== connection { fail("multiple data streams") }
                self.stream = connection
                if let file = self.destination {
                    do { try file.write(contentsOf: data) } catch { fail("destination write failed") }
                } else {
                    self.output.append(data)
                }
                self.received += data.count
            }
            if self.received == self.size { self.finish() }
            if complete || self.received > self.size { fail("incorrect payload size") }
            self.receive(connection)
        }
    }

    func finish() -> Never {
        try! destination?.synchronize()
        let end = now()
        let consumed = cpu() - cpuStart
        let hash: SHA256.Digest
        if let file = destination {
            try! file.seek(toOffset: 0)
            var digest = SHA256()
            // Drain Foundation's autoreleased buffers on each iteration,
            // rather than retaining a second copy of the file until exit.
            while autoreleasepool(invoking: { () -> Bool in
                guard let block = try! file.read(upToCount: chunk), !block.isEmpty else { return false }
                digest.update(data: block)
                return true
            }) {}
            hash = digest.finalize()
        } else {
            hash = SHA256.hash(data: output)
        }
        let hashed = now()
        let metrics: [String: Any] = [
            "bytes": received, "sha256": hash.map { String(format: "%02x", $0) }.joined(),
            "handshake_ms": ready - started, "transfer_ms": end - ready,
            "cpu_ms": consumed, "sha256_ms": hashed - end
        ]
        FileHandle.standardOutput.write(try! JSONSerialization.data(withJSONObject: metrics))
        exit(0)
    }
}

if #available(macOS 15.0, *) {
    try Trial(CommandLine.arguments).start()
    dispatchMain()
} else {
    fail("requires macOS 15 or later")
}
