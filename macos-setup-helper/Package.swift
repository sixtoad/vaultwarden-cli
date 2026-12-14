// swift-tools-version: 5.9
// The macOS setup helper (docs/design/macos-setup-helper.md, P2-P3): a root
// LaunchDaemon reached over XPC. SetupHelperCore holds every decision and runs
// in the tests with fakes; SetupHelper (the `vw-setup-helper` binary) and
// SetupProbe (`vw-setup-probe`, a device-check client) bind it to Security.framework.
import PackageDescription

let package = Package(
    name: "SetupHelper",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "vw-setup-helper", targets: ["SetupHelper"]),
        .executable(name: "vw-setup-probe", targets: ["SetupProbe"])
    ],
    targets: [
        .target(name: "SetupHelperCore"),
        .executableTarget(name: "SetupHelper", dependencies: ["SetupHelperCore"],
                          linkerSettings: [.linkedLibrary("bsm")]),
        .executableTarget(name: "SetupProbe", dependencies: ["SetupHelperCore"]),
        // Test-only: runs the P3 verbs against a temporary root and fake tools for the
        // Python parity check (scripts/test-macos-installer-parity.py). Not a product,
        // never signed, never packaged.
        .executableTarget(name: "InstallerParityDriver", dependencies: ["SetupHelperCore"]),
        .testTarget(name: "SetupHelperCoreTests", dependencies: ["SetupHelperCore"])
    ]
)
