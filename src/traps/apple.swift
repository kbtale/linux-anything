import AppKit
import AVFoundation
import CoreMIDI
import Darwin
import Foundation
import Security

struct Failure: Error {}
func require(_ ok: Bool) throws {
    if !ok { throw Failure() }
}

@objc protocol EchoService {
    func echo(_ value: String, reply: @escaping (String) -> Void)
}

final class Echo: NSObject, EchoService, NSXPCListenerDelegate {
    func echo(_ value: String, reply: @escaping (String) -> Void) { reply(value) }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection link: NSXPCConnection) -> Bool {
        link.exportedInterface = NSXPCInterface(with: EchoService.self)
        link.exportedObject = self
        link.resume()
        return true
    }
}

func test(_ key: String) throws {
    let name = "local.linuxanything." + UUID().uuidString
    switch key {
    case "MAC-01":
        let first = UserDefaults(suiteName: name)!
        defer { first.removePersistentDomain(forName: name) }
        first.set("navy", forKey: "colour")
        try require(UserDefaults(suiteName: name)?.string(forKey: "colour") == "navy")
        try require(UserDefaults(suiteName: name + ".other")?.string(forKey: "colour") == nil)
    case "MAC-02":
        let listener = NSXPCListener.anonymous()
        let service = Echo()
        listener.delegate = service
        listener.resume()
        let link = NSXPCConnection(listenerEndpoint: listener.endpoint)
        link.remoteObjectInterface = NSXPCInterface(with: EchoService.self)
        link.resume()
        defer {
            link.invalidate()
            listener.invalidate()
            withExtendedLifetime(service) {}
        }
        let received = DispatchSemaphore(value: 0)
        let proxy = link.remoteObjectProxy as! EchoService
        proxy.echo(name) { answer in
            if answer == name { received.signal() }
        }
        try require(received.wait(timeout: .now() + 4) == .success)
    case "MAC-03":
        let source = "source"
        let target = "copy"
        try Data([11]).write(to: URL(fileURLWithPath: source))
        var byte: UInt8 = 42
        try require(setxattr(source, name, &byte, 1, 0, 0) == 0)
        try FileManager.default.copyItem(atPath: source, toPath: target)
        byte = 0
        try require(getxattr(target, name, &byte, 1, 0, 0) == 1 && byte == 42)
    case "MAC-04":
        var scale = mach_timebase_info_data_t()
        try require(mach_timebase_info(&scale) == KERN_SUCCESS)
        let start = mach_continuous_time()
        usleep(20000)
        let elapsed = (mach_continuous_time() - start) * UInt64(scale.numer) / UInt64(scale.denom)
        try require(elapsed >= 15000000 && elapsed < 2000000000)
    case "MAC-05":
        try require(Thread.isMainThread)
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 120, height: 80), styleMask: [.titled], backing: .buffered, defer: false)
        window.title = name
        try require(window.title == name && window.contentView != nil)
    case "MAC-06":
        let query = [kSecClass: kSecClassGenericPassword, kSecAttrAccount: name, kSecAttrService: name] as [CFString: Any]
        var item = query
        item[kSecValueData] = Data([3, 5, 7])
        try require(SecItemAdd(item as CFDictionary, nil) == errSecSuccess)
        defer { SecItemDelete(query as CFDictionary) }
        var search = query
        search[kSecReturnData] = true
        var data: CFTypeRef?
        try require(SecItemCopyMatching(search as CFDictionary, &data) == errSecSuccess)
        try require((data as? Data) == Data([3, 5, 7]))
        try require(SecItemDelete(query as CFDictionary) == errSecSuccess)
        try require(SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound)
    case "MAC-07":
        let format = AVAudioFormat(standardFormatWithSampleRate: 48000, channels: 2)!
        let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: 128)!
        buffer.frameLength = 128
        let channels = buffer.floatChannelData!
        channels[0][3] = 0.5
        channels[1][3] = -0.5
        try require(channels[0][3] == 0.5 && channels[1][3] == -0.5)
    case "MAC-08":
        let list = UnsafeMutablePointer<MIDIPacketList>.allocate(capacity: 1)
        defer { list.deallocate() }
        var packet = MIDIPacketListInit(list)
        let on: [UInt8] = [144, 60, 80]
        let off: [UInt8] = [128, 60, 0]
        let size = MemoryLayout<MIDIPacketList>.size
        packet = MIDIPacketListAdd(list, size, packet, 1, on.count, on)!
        let second = MIDIPacketListAdd(list, size, packet, 2, off.count, off)!
        try require(list.pointee.numPackets == 2 && packet.pointee.data.0 == 144 && second.pointee.data.0 == 128 && second.pointee.timeStamp == 2)
    default: throw Failure()
    }
}

try test(CommandLine.arguments[1])
print("verified")
