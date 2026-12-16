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
    let input: Data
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
        input = try! Data(contentsOf: URL(fileURLWithPath: args[2]))
        chunk = Int(args[4])!
        identity = args[1] == "quic" ? createIdentity(args[3]) : nil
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
        let end = min(offset + chunk, input.count)
        sender.send(content: input.subdata(in: offset..<end), contentContext: .defaultStream,
                    isComplete: end == input.count, completion: .contentProcessed { error in
            if let error { fail("send: \(error)") }
            if end < self.input.count { self.send(end) }
        })
    }

    func receive(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: chunk) { data, _, complete, error in
            if let error { fail("receive: \(error)") }
            if let data, !data.isEmpty {
                if let stream = self.stream, stream !== connection { fail("multiple data streams") }
                self.stream = connection
                self.output.append(data)
            }
            if self.output.count == self.input.count { self.finish() }
            if complete || self.output.count > self.input.count { fail("incorrect payload size") }
            self.receive(connection)
        }
    }

    func finish() -> Never {
        let end = now()
        let consumed = cpu() - cpuStart
        let hash = SHA256.hash(data: output)
        let hashed = now()
        let metrics: [String: Any] = [
            "bytes": output.count, "sha256": hash.map { String(format: "%02x", $0) }.joined(),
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
