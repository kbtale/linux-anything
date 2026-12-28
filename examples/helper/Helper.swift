import Foundation

let home = URL(fileURLWithPath: ProcessInfo.processInfo.environment["HOME"]!)
let prefs = home.appendingPathComponent("helper.plist")
let ready = URL(fileURLWithPath: ProcessInfo.processInfo.environment["LA_READY_FILE"]!)
try Data("0".utf8).write(to: ready, options: .atomic)
while let request = readLine() {
    if request == "stop" {
        print("bye")
        fflush(stdout)
        break
    }
    if request.hasPrefix("save ") {
        let value = String(request.dropFirst(5))
        let data = try PropertyListEncoder().encode(["theme": value])
        try data.write(to: prefs, options: .atomic)
        print("saved")
    } else if request == "get" {
        let data = try Data(contentsOf: prefs)
        let values = try PropertyListDecoder().decode([String: String].self, from: data)
        print(values["theme"] ?? "unset")
    } else {
        print("unknown")
    }
    fflush(stdout)
}
