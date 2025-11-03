import React, { useEffect, useState, useRef } from "react";

function runDetectionChecks() {
    const reasons = [];
    const details = {};
    let score = 0;

    function flag(reason, meta = {}) {
        reasons.push(reason);
        score += 1;
        if (!details[reason]) details[reason] = [];
        details[reason].push(meta);
        console.warn("Extension-detection flag:", reason, meta || "");
    }

    try {
        const hasFocusSrc =
            document.hasFocus && document.hasFocus.toString
                ? document.hasFocus.toString()
                : "";
        details.hasFocusSrc = hasFocusSrc;
        if (!hasFocusSrc.includes("[native code]")) {
            flag("document.hasFocus() overridden", {
                snippet: hasFocusSrc.slice(0, 200),
            });
        }
    } catch (e) {
        details.hasFocusError = String(e);
    }

    // Detect visibilitychange event interception
    try {
        let visibilityEventIntercepted = false;
        const testFn = () => (visibilityEventIntercepted = true);
        document.addEventListener("visibilitychange", testFn);
        document.dispatchEvent(new Event("visibilitychange"));
        document.removeEventListener("visibilitychange", testFn);
        if (!visibilityEventIntercepted) {
            flag("visibilitychange event appears intercepted", {});
        }
        details.visibilityEventIntercepted = visibilityEventIntercepted;
    } catch (e) {
        details.visibilityTestError = String(e);
    }

    // Check for tampered APIs
    const apisToCheck = [
        { name: "fetch", ref: window.fetch },
        {
            name: "XMLHttpRequest.open",
            ref: window.XMLHttpRequest && window.XMLHttpRequest.prototype.open,
        },
        { name: "Notification", ref: window.Notification },
        { name: "WebSocket", ref: window.WebSocket },
        { name: "console.log", ref: console.log },
    ];

    apisToCheck.forEach((api) => {
        try {
            const src = api.ref && api.ref.toString ? api.ref.toString() : "";
            details[api.name] = src.slice(0, 200);
            if (src && !src.includes("[native code]") && src.length > 30) {
                flag(`${api.name} appears modified`, {
                    snippet: src.slice(0, 200),
                });
            }
            if (src && src.toLowerCase().includes("extension")) {
                flag(`${api.name} source contains "extension"`, {
                    snippet: src.slice(0, 200),
                });
            }
        } catch (e) {
            details[api.name + "_error"] = String(e);
        }
    });

    // Check if scripts loaded from extensions
    try {
        const scriptSrcs = Array.from(document.scripts).map((s) => s.src || "");
        const extensionScriptMatches = scriptSrcs.filter(
            (src) =>
                src.includes("chrome-extension://") ||
                src.includes("moz-extension://")
        );
        details.scriptSrcs = scriptSrcs.slice(0, 30);
        if (extensionScriptMatches.length) {
            flag("Found scripts loaded from extension URLs", {
                matches: extensionScriptMatches,
            });
        }
    } catch (e) {
        details.scriptScanError = String(e);
    }

    // Check for suspicious global variables
    try {
        const suspiciousPatterns = [
            "alwaysactive",
            "always_active",
            "alwaysactivewindow",
            "grammarly",
            "sessionbuddy",
            "tampermonkey",
            "metamask",
            "darkreader",
            "adblock",
            "ublock",
            "adguard",
        ];
        const globals = Object.keys(window);
        const matched = globals.filter((name) =>
            suspiciousPatterns.some((p) => name.toLowerCase().includes(p))
        );
        details.globalMatches = matched.slice(0, 20);
        if (matched.length) {
            flag("Potential global variable leaks found", { matched });
        }
    } catch (e) {
        details.globalScanError = String(e);
    }

    try {
        const hv = {
            visibilityState: document.visibilityState,
            hasFocus: document.hasFocus && document.hasFocus(),
        };
        details.visibilityVsFocus = hv;
        if (hv.visibilityState === "visible" && hv.hasFocus === false) {
            details.visibilityFocusMismatch = hv;
        }
    } catch (e) {
        details.visibilityFocusError = String(e);
    }

    const isSuspicious = score > 0;
    const firstReason = isSuspicious ? reasons[0] : "No suspicious behavior found.";

    return { isSuspicious, score, reasons, details, firstReason };
}

export default function App() {
    const [state, setState] = useState({
        scanning: true,
        isSuspicious: false,
        reasons: [],
        score: 0,
        details: {},
        firstReason: "",
    });
    const mountedRef = useRef(false);

    const scanOnce = () => {
        setState((prev) => ({ ...prev, scanning: true }));
        try {
            const result = runDetectionChecks();
            setState({
                scanning: false,
                isSuspicious: result.isSuspicious,
                reasons: result.reasons,
                score: result.score,
                details: result.details,
                firstReason: result.firstReason,
            });
            console.log("Extension detection result:", result);
        } catch (err) {
            console.error("Detection error:", err);
            setState({
                scanning: false,
                isSuspicious: true,
                reasons: ["detection-runtime-error"],
                score: 1,
                details: { error: String(err) },
                firstReason: "Detection runtime error",
            });
        }
    };

    useEffect(() => {
        mountedRef.current = true;
        scanOnce();

        const interval = setInterval(() => {
            if (mountedRef.current) scanOnce();
        }, 15_000);

        return () => {
            mountedRef.current = false;
            clearInterval(interval);
        };
    }, []);

    const { scanning, isSuspicious, firstReason } = state;

    if (scanning) {
        return <h1>Running scan...</h1>;
    }

    if (isSuspicious) {
        return (
            <div>
                <h1>⚠️ Suspicious activity detected!</h1>
                <p>Reason: {firstReason}</p>
            </div>
        );
    }

    return <h1>✅ Safe — No suspicious activity detected</h1>;
}
