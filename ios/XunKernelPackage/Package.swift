// swift-tools-version: 6.2

import PackageDescription

let package = Package(
    name: "XunKernelPackage",
    platforms: [
        .iOS(.v26),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "XunKernel",
            targets: ["XunKernel"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "XunKernelFFI",
            path: "artifacts/apple/XunKernelFFI.xcframework"
        ),
        .target(
            name: "XunKernel",
            dependencies: [
                .target(name: "XunKernelFFI", condition: .when(platforms: [.iOS])),
            ]
        ),
        .testTarget(
            name: "XunKernelTests",
            dependencies: ["XunKernel"]
        ),
    ]
)
