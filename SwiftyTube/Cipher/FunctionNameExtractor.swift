//
//  FunctionNameExtractor.swift
//  SwiftyTube
//
//  Created by 686udjie on 03/10/2026.
//

import Foundation

/// Cipher + n-transform functions from player.js (config first, regex fallback).
public actor FunctionNameExtractor {
    public static let shared = FunctionNameExtractor()

    /// Result of extracting cipher functions from player.js.
    public struct ExtractedFunctions: Codable, Sendable {
        /// Sig function body, callable.
        public var sigJs: String
        /// n-transform body, callable.
        public var nJs: String?
        /// URL builder class on `window.g`.
        public var nClass: String?
        /// Modern call expression matching `player_configs.json` (e.g. `Kl(32,7392,INPUT)`).
        public var sigExpression: String?

        public init(
            sigJs: String,
            nJs: String? = nil,
            nClass: String? = nil,
            sigExpression: String? = nil
        ) {
            self.sigJs = sigJs
            self.nJs = nJs
            self.nClass = nClass
            self.sigExpression = sigExpression
        }

        fileprivate var hasExtractedData: Bool {
            !sigJs.isEmpty
                || !(sigExpression ?? "").isEmpty
                || !(nClass ?? "").isEmpty
                || !(nJs ?? "").isEmpty
        }
    }

    private let configStore: PlayerConfigStore
    private var heuristicCache: [String: ExtractedFunctions] = [:]

    public init(configStore: PlayerConfigStore = .shared) {
        self.configStore = configStore
    }

    /// Cipher functions from player.js (config lookup, else heuristics).
    public func extract(from playerJs: String, playerHash: String? = nil) async throws -> ExtractedFunctions {
        // Try config store first.
        if let hash = playerHash,
           let config = await configStore.config(for: hash) {
            // If we already have the function bodies, use them.
            if let sigBody = config.sigFunction.body,
               let nBody = config.nFunction.body {
                return ExtractedFunctions(
                    sigJs: wrapSigFunction(sigBody, hash: hash),
                    nJs: wrapNFunction(nBody)
                )
            }
            // If we have extraction patterns, try those.
            if let sigPattern = config.sigFunction.extractPattern {
                if let sigBody = extractByPattern(sigPattern, from: playerJs) {
                    let nBody: String?
                    if let nPattern = config.nFunction.extractPattern {
                        nBody = extractByPattern(nPattern, from: playerJs)
                    } else {
                        nBody = extractNFunctionHeuristic(playerJs)
                    }
                    return ExtractedFunctions(
                        sigJs: wrapSigFunction(sigBody, hash: hash),
                        nJs: nBody.map { wrapNFunction($0) }
                    )
                }
            }
        }

        // Check per-hash heuristic cache before scanning player.js.
        if let hash = playerHash, !hash.isEmpty {
            if let memCached = heuristicCache[hash] {
                return memCached
            }
            let defaultsKey = Self.heuristicDefaultsKey(for: hash)
            if let data = UserDefaults.standard.data(forKey: defaultsKey),
               let diskCached = try? JSONDecoder().decode(ExtractedFunctions.self, from: data),
               diskCached.hasExtractedData {
                heuristicCache[hash] = diskCached
                return diskCached
            }
        }

        // Fallback to heuristic extraction.
        let extracted = try extractHeuristic(from: playerJs)
        if let hash = playerHash, !hash.isEmpty, extracted.hasExtractedData {
            heuristicCache[hash] = extracted
            if let data = try? JSONEncoder().encode(extracted) {
                UserDefaults.standard.set(data, forKey: Self.heuristicDefaultsKey(for: hash))
            }
        }
        return extracted
    }

    private static func heuristicDefaultsKey(for hash: String) -> String {
        "swiftytube.heuristicCipher.\(hash)"
    }

    /// Extracts the signature timestamp from player.js.
    public func extractSignatureTimestamp(from playerJs: String) -> Int? {
        let patterns = [
            #/signatureTimestamp["':\s]+(\d+)/#,
            #/signatureTimestamp["']\s*:\s*(\d+)/#
        ]
        for pattern in patterns {
            if let match = playerJs.firstMatch(of: pattern) {
                return Int(match.1)
            }
        }
        return nil
    }

    // MARK: - Heuristic Extraction

    private func extractHeuristic(from js: String) throws -> ExtractedFunctions {
        let sigExpression = extractSigExpressionHeuristic(js)
        let nClass = extractNClassHeuristic(js)
        let sigBody = sigExpression == nil ? extractCipherFunctionHeuristic(js) : nil
        let nBody = nClass == nil ? extractNFunctionHeuristic(js) : nil
        return ExtractedFunctions(
            sigJs: sigBody.map { wrapSigFunction($0) } ?? "",
            nJs: nBody.map { wrapNFunction($0) },
            nClass: nClass,
            sigExpression: sigExpression
        )
    }

    /// Extracts modern cipher expression callsites near `set("alr","yes")`.
    private func extractSigExpressionHeuristic(_ js: String) -> String? {
        let pattern = #"set\(["']alr["'],\s*["']yes["']\)[^}]{0,120}?([A-Za-z0-9_$]+)\((\d+),\s*(\d+),\s*(?:decodeURIComponent\(|[A-Za-z0-9_$]+\(\d+,\s*\d+,\s*)"#
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else {
            return nil
        }
        let nsJs = js as NSString
        guard let match = regex.firstMatch(in: js, range: NSRange(location: 0, length: nsJs.length)),
              match.numberOfRanges >= 4 else {
            return nil
        }
        let fn = nsJs.substring(with: match.range(at: 1))
        let arg1 = nsJs.substring(with: match.range(at: 2))
        let arg2 = nsJs.substring(with: match.range(at: 3))
        return "\(fn)(\(arg1),\(arg2),INPUT)"
    }

    /// Deobfuscation fn: needs .split("") + .join("").
    private func extractCipherFunctionHeuristic(_ js: String) -> String? {
        scanFunctions(in: js, bodyValidator: hasCipherPatterns, maxBodyLength: 3000)
    }

    /// n-transform fn: needs charCodeAt + fromCharCode.
    private func extractNFunctionHeuristic(_ js: String) -> String? {
        scanFunctions(in: js, bodyValidator: hasNTransformPatterns, maxBodyLength: 3000)
    }

    /// First function body passing the validator.
    private func scanFunctions(
        in js: String,
        bodyValidator: (String) -> Bool,
        maxBodyLength: Int
    ) -> String? {
        let nsJs = js as NSString
        let fullRange = NSRange(location: 0, length: nsJs.length)

        guard let funcRegex = try? NSRegularExpression(
            pattern: #"\bfunction\s*\([^)]*\)\s*\{"#,
            options: []
        ) else { return nil }

        let matches = funcRegex.matches(in: js, range: fullRange)
        for match in matches {
            let start = match.range.location
            guard let end = findMatchingBrace(nsJs, from: start, maxLength: maxBodyLength) else { continue }
            let bodyRange = NSRange(location: start, length: end - start + 1)
            guard bodyRange.length < maxBodyLength else { continue }

            let body = nsJs.substring(with: bodyRange)
            if bodyValidator(body) {
                return body
            }
        }

        // Try alternate: method-assignment form (e.g. `x.y = function(...){...}`).
        guard let methodRegex = try? NSRegularExpression(
            pattern: #"\w+\s*=\s*function\s*\([^)]*\)\s*\{"#,
            options: []
        ) else { return nil }

        let methodMatches = methodRegex.matches(in: js, range: fullRange)
        for match in methodMatches {
            let start = match.range.location
            guard let end = findMatchingBrace(nsJs, from: start, maxLength: maxBodyLength) else { continue }
            let bodyRange = NSRange(location: start, length: end - start + 1)
            guard bodyRange.length < maxBodyLength else { continue }

            let body = nsJs.substring(with: bodyRange)
            if bodyValidator(body),
               let funcRange = body.range(of: "function") {
                let funcStr = String(body[funcRange.lowerBound...])
                if bodyValidator(funcStr) {
                    return funcStr
                }
            }
        }

        return nil
    }

    /// A cipher function must contain both `.split("")` and `.join("")`.
    private func hasCipherPatterns(_ body: String) -> Bool {
        let hasSplit = body.contains(#".split("")"#) || body.contains(".split('')")
        let hasJoin = body.contains(#".join("")"#) || body.contains(".join('')")
        return hasSplit && hasJoin
    }

    /// An n-transform function must invoke `charCodeAt` and `fromCharCode`.
    private func hasNTransformPatterns(_ body: String) -> Bool {
        body.contains("charCodeAt") && body.contains("fromCharCode")
    }

    /// Extract the URL builder class name (nClass) from player.js heuristically.
    private func extractNClassHeuristic(_ js: String) -> String? {
        let patterns = [
            #"\(?new\s+g\.(\w+)\([^,]+,\s*(?:!0|true)\)\)?\s*\.[\w$]+\(\s*['""]n['""]\s*\)"#,
            #"new\s+g\.(\w+)\([^,]+,\s*!0\)"#
        ]

        let nsJs = js as NSString
        for pattern in patterns {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { continue }
            let matches = regex.matches(in: js, range: NSRange(location: 0, length: nsJs.length))
            guard let match = matches.first else { continue }
            return nsJs.substring(with: match.range(at: 1))
        }
        return nil
    }

    // MARK: - Brace Matching

    /// Closing-brace match from the first `{` at/after `from`.
    private func findMatchingBrace(_ str: NSString, from start: Int, maxLength: Int? = nil) -> Int? {
        let totalLength = str.length
        guard start >= 0, start < totalLength else { return nil }

        let limit = maxLength.map { min(totalLength, start + $0) } ?? totalLength
        let openBraceUnit: unichar = 0x7B // '{'
        let closeBraceUnit: unichar = 0x7D // '}'
        let backslashUnit: unichar = 0x5C // backslash
        let singleQuoteUnit: unichar = 0x27 // single quote
        let doubleQuoteUnit: unichar = 0x22 // double quote

        var openOffset: Int?
        for idx in start ..< limit where str.character(at: idx) == openBraceUnit {
            openOffset = idx
            break
        }
        guard let openOffset else { return nil }

        var depth = 0
        var inSingleQuote = false
        var inDoubleQuote = false
        var escaped = false

        for offset in openOffset ..< limit {
            let unit = str.character(at: offset)

            if escaped {
                escaped = false
                continue
            }

            if unit == backslashUnit { escaped = true; continue }

            if unit == singleQuoteUnit && !inDoubleQuote { inSingleQuote.toggle(); continue }
            if unit == doubleQuoteUnit && !inSingleQuote { inDoubleQuote.toggle(); continue }

            if !inSingleQuote && !inDoubleQuote {
                if unit == openBraceUnit {
                    depth += 1
                } else if unit == closeBraceUnit {
                    depth -= 1
                    if depth == 0 { return offset }
                }
            }
        }
        return nil
    }

    // MARK: - Pattern Extraction

    /// Extract a function body using a regex pattern.
    private func extractByPattern(_ pattern: String, from js: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let nsJs = js as NSString
        guard let match = regex.firstMatch(in: js, range: NSRange(location: 0, length: nsJs.length)) else {
            return nil
        }
        let start = match.range.location
        guard let end = findMatchingBrace(nsJs, from: start) else { return nil }
        return nsJs.substring(with: NSRange(location: start, length: end - start + 1))
    }

    // MARK: - Wrapping

    /// Wrap the extracted cipher function body as a callable JS expression.
    private func wrapSigFunction(_ body: String, hash: String? = nil) -> String {
        "(\(body))"
    }

    /// Wrap the extracted n-transform function body as a callable JS expression.
    private func wrapNFunction(_ body: String) -> String {
        "(\(body))"
    }
}
