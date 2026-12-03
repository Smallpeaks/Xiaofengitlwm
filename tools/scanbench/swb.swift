import Foundation
import CoreWLAN

guard let iface = CWWiFiClient.shared().interface() else {
    print("no interface")
    exit(1)
}
print("iface=\(iface.interfaceName ?? "?") power=\(iface.powerOn() ? "on" : "off")")
for i in 1...6 {
    let t0 = Date()
    var n = -1
    do {
        n = try iface.scanForNetworks(withSSID: nil).count
    } catch {
        print("run \(i) error: \(error)")
    }
    print(String(format: "run %d: %.3fs nets=%d", i, Date().timeIntervalSince(t0), n))
    usleep(300_000)
}
