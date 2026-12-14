import XCTest
import AppKit

// The signed app runs outside the test process. Only test actions and acknowledgements
// cross this directory. The billing server and session files stay in the Python fixture.
final class DesktopUITests: XCTestCase {
    private let commands = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().appendingPathComponent("commands")

    @MainActor
    func testReleasedClient() throws {
        continueAfterFailure = false
        let target = try String(contentsOf: commands.appendingPathComponent("bundle"), encoding: .utf8)
        let app = XCUIApplication(url: URL(fileURLWithPath: target))
        let window = app.windows.firstMatch
        app.launchArguments = ["-AppleLanguages", "(en)", "-AppleLocale", "en_US"]
        app.launch()
        XCTAssertTrue(window.waitForExistence(timeout: 30))
        defer { app.terminate() }
        let limit = Date().addingTimeInterval(490)
        var index = 0
        while Date() < limit {
            let command = commands.appendingPathComponent("request-\(index)")
            guard let action = try? String(contentsOf: command, encoding: .utf8) else {
                Thread.sleep(forTimeInterval: 0.1)
                continue
            }
            var result = "ok"
            switch action {
            case "connect", "disconnect":
                let control = window.switches.firstMatch
                if control.exists && control.isHittable {
                    control.click()
                } else {
                    window.coordinate(withNormalizedOffset: CGVector(dx: 0.855, dy: 0.168)).click()
                }
            case "hide":
                window.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
                    .withOffset(CGVector(dx: 14, dy: 14)).click()
                let hidden = XCTNSPredicateExpectation(predicate: NSPredicate(format: "exists == false"), object: window)
                XCTAssertEqual(XCTWaiter.wait(for: [hidden], timeout: 6), .completed)
                XCTAssertNotEqual(app.state, .notRunning)
            case "reopen":
                let original = app.state
                XCTAssertNotEqual(original, .notRunning)
                NSWorkspace.shared.open(URL(fileURLWithPath: target))
                XCTAssertTrue(window.waitForExistence(timeout: 8))
                app.activate()
            case "blocked":
                let blocked = window.descendants(matching: .any).matching(
                    NSPredicate(format: "label CONTAINS[c] 'Payment failed' OR value CONTAINS[c] 'Payment failed'")
                ).firstMatch
                result = blocked.waitForExistence(timeout: 9) ? "blocked" : "missing"
            case "diagnose":
                print("Signed UI hierarchy: \(window.debugDescription.prefix(4300))")
            case "finish":
                return
            default:
                XCTFail("Unsupported UI fixture action")
            }
            try result.write(to: commands.appendingPathComponent("reply-\(index)"), atomically: true, encoding: .utf8)
            index += 1
        }
        XCTFail("Desktop test exceeded its deadline")
    }
}
