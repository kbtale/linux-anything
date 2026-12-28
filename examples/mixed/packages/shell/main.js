const native = require("./build/Release/desktop.node")

function showLocation() {
    const location = native.currentDirectory()
    if (location !== process.cwd()) throw new Error("Directory mismatch")
    console.log(location)
}

if (process.versions.electron) {
    const { app } = require("electron")
    app.whenReady().then(showLocation).finally(() => app.quit())
} else {
    showLocation()
}
