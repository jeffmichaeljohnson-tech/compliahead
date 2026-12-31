// swift-tools-version:5.9
// Library package for typechecking and `swift build` of the iOS companion source on a Mac host.
// The installable iOS app is the XcodeGen target in `project.yml`; SwiftPM cannot produce an iOS app bundle.
import PackageDescription

let package = Package(
    name: "CompliAheadMobile",
    platforms: [.iOS(.v17), .macOS(.v14), .watchOS(.v10)],
    products: [
        .library(name: "CompliAheadMobile", targets: ["CompliAheadMobile"]),
    ],
    targets: [
        .target(
            name: "CompliAheadMobile",
            path: ".",
            exclude: ["Info.plist", "CompliAheadMobile.entitlements", "PrivacyInfo.xcprivacy", "project.yml"],
            sources: ["NomosMobileApp.swift"]
        ),
    ]
)
