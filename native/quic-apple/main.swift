// A single QUIC stream for the paired device process. The parent handles
// authorization, attempt binding and file framing. This helper sees bytes only.
import Darwin
import Foundation
import Network
import Security

private let alpn = "tw-file-1"
private let blockSize = 256 * 1024

private func fail(_ reason: String) -> Never {
    fputs("team-workers QUIC: \(reason)\n", stderr)
    exit(1)
}

private func writeOutput(_ data: Data) {
    data.withUnsafeBytes { bytes in
        var cursor = 0
        while cursor < bytes.count {
            let size = Darwin.write(STDOUT_FILENO, bytes.baseAddress!.advanced(by: cursor), bytes.count - cursor)
            if size < 0 && errno == EINTR { continue }
            guard size > 0 else { fail("stdout closed") }
            cursor += size
        }
    }
}

@available(macOS 15.0, *)
private func identity(in dir: URL) -> sec_identity_t {
    guard let p12 = try? Data(contentsOf: dir.appendingPathComponent("loopback.p12")) else {
        fail("missing identity")
    }
    let options: [String: Any] = [
        kSecImportExportPassphrase as String: "loopback",
        kSecImportToMemoryOnly as String: true
    ]
    var items: CFArray?
    let status = SecPKCS12Import(p12 as CFData, options as CFDictionary, &items)
    guard status == errSecSuccess,
          let item = (items as? [[String: Any]])?.first,
          let object = item[kSecImportItemIdentity as String],
          CFGetTypeID(object as CFTypeRef) == SecIdentityGetTypeID(),
          let local = sec_identity_create(object as! SecIdentity) else {
        fail("invalid identity")
    }
    return local
}

@available(macOS 15.0, *)
private final class Bridge {
    // All connection state belongs to this serial queue. Neither blocking pipe
    // may occupy it, or a full stdout could stall the opposite direction.
    let network = DispatchQueue(label: "team-workers.quic")
    let output = DispatchQueue(label: "team-workers.quic.stdout")
    let input = DispatchQueue(label: "team-workers.quic.stdin")
    var listener: NWListener?
    var candidates: [NWConnection] = []
    var stream: NWConnection?
    var closing = false

    func start(host: NWEndpoint.Host, port: NWEndpoint.Port?, directory: URL) throws {
        let quic = NWProtocolQUIC.Options(alpn: [alpn])
        quic.direction = .bidirectional
        quic.idleTimeout = 120_000
        quic.initialMaxData = 4 * 1024 * 1024
        quic.initialMaxStreamDataBidirectionalLocal = quic.initialMaxData
        quic.initialMaxStreamDataBidirectionalRemote = quic.initialMaxData
        quic.initialMaxStreamsBidirectional = 1
        quic.initialMaxStreamsUnidirectional = 0
        if port == nil {
            sec_protocol_options_set_local_identity(quic.securityProtocolOptions, identity(in: directory))
        } else {
            guard let pin = try? Data(contentsOf: directory.appendingPathComponent("cert.der")),
                  SecCertificateCreateWithData(nil, pin as CFData) != nil else {
                fail("invalid certificate")
            }
            sec_protocol_options_set_verify_block(quic.securityProtocolOptions, { _, peer, done in
                let trust = sec_trust_copy_ref(peer).takeRetainedValue()
                let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
                done(chain?.first.map { SecCertificateCopyData($0) as Data } == pin)
            }, network)
        }
        let params = NWParameters(quic: quic)
        if let port {
            attach(NWConnection(host: host, port: port, using: params))
        } else {
            params.requiredLocalEndpoint = .hostPort(host: host, port: .any)
            let server = try NWListener(using: params)
            listener = server
            server.newConnectionHandler = { connection in
                // Network.framework may provide a control connection before
                // the first application stream. Only that stream carries data.
                if self.stream != nil || self.candidates.count >= 2 {
                    connection.cancel()
                    return
                }
                self.attach(connection)
            }
            server.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    guard let bound = server.port else { fail("missing bound port") }
                    writeOutput(Data("PORT \(bound.rawValue)\n".utf8))
                case .failed, .waiting: fail("listen failed")
                default: break
                }
            }
            server.start(queue: network)
        }
        network.asyncAfter(deadline: .now() + .seconds(15)) {
            if self.stream == nil { fail("handshake timed out") }
        }
        // Watch EOF even before there is a remote endpoint.
        readInput()
    }

    private func attach(_ connection: NWConnection) {
        candidates.append(connection)
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard let meta = connection.metadata(definition: NWProtocolQUIC.definition) as? NWProtocolQUIC.Metadata,
                      meta.negotiatedALPN == alpn else {
                    fail("application protocol mismatch")
                }
                meta.keepAlive = .seconds(15)
                if self.listener == nil { self.select(connection) }
                self.receive(connection)
            case .waiting, .failed, .cancelled:
                if self.closing { exit(0) }
                if self.stream == nil || self.stream === connection { fail("connection closed") }
            default: break
            }
        }
        connection.start(queue: network)
    }

    private func select(_ connection: NWConnection) {
        guard stream == nil else { fail("unexpected QUIC stream") }
        stream = connection
        writeOutput(Data("READY\n".utf8))
    }

    private func receive(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: blockSize) { data, _, complete, error in
            if let data, !data.isEmpty {
                if self.stream == nil { self.select(connection) }
                guard self.stream === connection else { fail("multiple data streams") }
                // Limit queued memory to one receive. Resume only after the
                // parent has drained this entire block from stdout.
                self.output.async {
                    writeOutput(data)
                    self.network.async {
                        if complete || error != nil { exit(self.closing || (complete && error == nil) ? 0 : 1) }
                        self.receive(connection)
                    }
                }
            } else if complete || error != nil {
                if self.stream == nil || self.stream === connection {
                    exit(self.closing || (complete && error == nil) ? 0 : 1)
                }
            } else {
                self.receive(connection)
            }
        }
    }

    private func readInput() {
        input.async {
            var data = Data(count: blockSize)
            let count = data.withUnsafeMutableBytes { Darwin.read(STDIN_FILENO, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { self.readInput(); return }
            guard count >= 0 else { fail("stdin read failed") }
            data.count = count
            let block = data
            self.network.async {
                if block.isEmpty {
                    self.close()
                    return
                }
                guard let connection = self.stream else { fail("data before ready") }
                connection.send(content: block, contentContext: .defaultStream, isComplete: false,
                                completion: .contentProcessed { error in
                    if error != nil { fail("send failed") }
                    self.readInput()
                })
            }
        }
    }

    private func close() {
        closing = true
        guard let connection = stream else { exit(0) }
        // No unbounded wait if the remote peer went away during cancellation.
        // contentProcessed means local enqueue, not delivery. Allow time for
        // queued data and FIN to reach the peer before releasing the endpoint.
        network.asyncAfter(deadline: .now() + .milliseconds(800)) { exit(0) }
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true,
                        completion: .contentProcessed { error in
                            if error != nil { exit(0) }
                        })
    }
}

private func main() {
    signal(SIGPIPE, SIG_IGN)
    let args = CommandLine.arguments
    let port: NWEndpoint.Port?
    if args.count == 4 && args[1] == "listen" {
        port = nil
    } else if args.count == 5 && args[1] == "connect", let p = UInt16(args[3]), p > 0 {
        port = NWEndpoint.Port(rawValue: p)
    } else {
        fail("expected listen IP IDENTITY_DIR or connect IP PORT IDENTITY_DIR")
    }
    let host = NWEndpoint.Host(args[2])
    switch host {
    case .ipv4(let ip):
        if ip.isMulticast || (port != nil && ip == .any) { fail("invalid peer address") }
    case .ipv6(let ip):
        if ip.isMulticast || (port != nil && ip.isAny) { fail("invalid peer address") }
    default: fail("expected an IP address")
    }
    guard #available(macOS 15.0, *) else { fail("requires macOS 15 or newer") }
    let bridge = Bridge()
    do {
        try bridge.start(host: host, port: port, directory: URL(fileURLWithPath: args.last!))
    } catch {
        fail("startup failed")
    }
    dispatchMain()
}

main()
