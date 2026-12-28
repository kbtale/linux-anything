import Foundation

func saveTheme(_ value: String) {
    UserDefaults.standard.set(value, forKey: "Theme")
}

func run() {
    if CommandLine.arguments.count == 2 {
        saveTheme(CommandLine.arguments[1])
    } else if let theme = UserDefaults.standard.string(forKey: "Theme") {
        print(theme)
    } else {
        exit(1)
    }
}

run()
