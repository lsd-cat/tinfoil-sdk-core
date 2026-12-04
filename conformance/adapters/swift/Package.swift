// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "EHBPAdapter",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(name: "tinfoil-sdk-core", path: "../../..")  // named: the identity must not depend on the checkout directory
    ],
    targets: [
        .executableTarget(
            name: "ehbp-adapter",
            dependencies: [.product(name: "EHBP", package: "tinfoil-sdk-core")]
        )
    ]
)
