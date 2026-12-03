import Foundation
import CoreWLAN

guard let iface = CWWiFiClient.shared().interface() else {
    print("no interface"); exit(1)
}
for ssid in ["H3C-WFWI-6G", "幸福一家人"] {
    let t0 = Date()
    var n = -1
    do { n = try iface.scanForNetworks(withSSID: Data(ssid.utf8)).count } catch { print("\(ssid) error \(error)") }
    print(String(format: "directed %@: %.3fs nets=%d", ssid, Date().timeIntervalSince(t0), n))
    usleep(1_000_000)
}
let t1 = Date()
var w = -1
do { w = try iface.scanForNetworks(withSSID: nil).count } catch { print("wild error \(error)") }
print(String(format: "broadcast: %.3fs nets=%d", Date().timeIntervalSince(t1), w))
