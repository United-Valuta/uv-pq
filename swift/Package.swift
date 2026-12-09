// swift-tools-version:5.9
// UV-PQ for Swift over the Rust core's C ABI. Link the built library, e.g. on Linux:
//   swift test -Xlinker -L../rust/target/release -Xlinker -luvpq_ffi
// On Apple platforms ship uvpq_ffi as an XCFramework (static library per architecture).
import PackageDescription

let package = Package(
    name: "UvPq",
    products: [.library(name: "UvPq", targets: ["UvPq"])],
    targets: [
        .target(name: "CUvPq", path: "Sources/CUvPq"),
        .target(name: "UvPq", dependencies: ["CUvPq"], path: "Sources/UvPq"),
        .testTarget(name: "UvPqTests", dependencies: ["UvPq"], path: "Tests/UvPqTests"),
    ]
)
