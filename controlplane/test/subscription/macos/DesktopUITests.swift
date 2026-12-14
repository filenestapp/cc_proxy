import XCTest
import AppKit
import Vision

// The signed app runs outside the test process. Only test actions and acknowledgements
// cross this directory. The billing server and session files stay in the Python fixture.
final class DesktopUITests: XCTestCase {
    private let commands = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().appendingPathComponent("commands")

    @MainActor
    private func billingNotice(_ window: XCUIElement) throws -> Bool {
        // WebKit may flatten live-region text in the accessibility hierarchy.
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["en-US"]
        request.recognitionLevel = .accurate
        try VNImageRequestHandler(data: window.screenshot().pngRepresentation).perform([request])
        let text = (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
        let normalized = text.lowercased()
        let words = normalized.split { !$0.isLetter }.map(String.init)
        print("Billing screenshot words: " + words.prefix(70).joined(separator: " "))
        let notice = normalized.contains("payment failed") || normalized.contains("update your billing")
            || (words.contains("payment") && words.contains("failed") && words.contains("billing"))
        let disabled = window.switches.firstMatch.exists && !window.switches.firstMatch.isEnabled
        let account = normalized.contains("account center")
        print("Visible billing notice: \(notice), disabled switch: \(disabled), account center: \(account)")
        return notice && disabled && account
    }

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
                XCTAssertTrue(control.waitForExistence(timeout: 12))
                let deadline = Date().addingTimeInterval(10)
                while (!control.isEnabled || !control.isHittable) && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.2)
                }
                XCTAssertTrue(control.isEnabled && control.isHittable)
                print("Starting test action: \(action), switch: \(String(describing: control.value))")
                control.click()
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
                let deadline = Date().addingTimeInterval(10)
                result = "missing"
                repeat {
                    if try billingNotice(window) {
                        result = "blocked"
                        break
                    }
                    Thread.sleep(forTimeInterval: 0.25)
                } while Date() < deadline
                let screenshot = XCTAttachment(screenshot: window.screenshot())
                screenshot.name = "billing-block"
                screenshot.lifetime = .keepAlways
                add(screenshot)
                print("Billing hierarchy: \(window.debugDescription.prefix(8000))")
            case "diagnose":
                print("Signed UI hierarchy: \(window.debugDescription.prefix(9000))")
            case "finish":
                return
            default:
                XCTFail("Unsupported UI fixture action")
            }
            print("AIFREE_UI_ACK_\(index):\(result)")
            fflush(stdout)
            index += 1
        }
        XCTFail("Desktop test exceeded its deadline")
    }
}
