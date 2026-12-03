//
//  RequestBuilderTests.swift
//  SwiftyTubeTests
//
//  Created by 686udjie on 03/10/2026.
//

import Testing

@testable import SwiftyTube

@Suite("RequestBuilder")
struct RequestBuilderTests {
    @Test("Search request carries client headers and JSON body")
    func searchRequest() {
        let request = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "search",
            body: ["query": "test"],
            client: .web,
            auth: .guest
        )
        #expect(request.httpMethod == "POST")
        #expect(request.url?.absoluteString == "https://www.youtube.com/youtubei/v1/search")
        #expect(request.value(forHTTPHeaderField: "Content-Type") == "application/json")
        #expect(request.value(forHTTPHeaderField: "X-YouTube-Client-Name") == "1")
        #expect(request.value(forHTTPHeaderField: "X-YouTube-Client-Version") == YouTubeClient.web.clientVersion)
        #expect(request.value(forHTTPHeaderField: "X-Origin") == "https://www.youtube.com")
        #expect(request.value(forHTTPHeaderField: "User-Agent") == YouTubeClient.web.userAgent)
        #expect(request.httpBody != nil)
    }

    @Test("Music service routes to the music host")
    func musicRouting() {
        let request = RequestBuilder.buildRequest(
            config: .music,
            endpoint: "search",
            body: ["query": "test"],
            client: .webRemix,
            auth: .guest
        )
        #expect(request.url?.absoluteString == "https://music.youtube.com/youtubei/v1/search")
        #expect(request.value(forHTTPHeaderField: "X-Origin") == "https://music.youtube.com")
    }

    @Test("Visitor data header only when present")
    func visitorData() {
        var auth = AuthState.guest
        auth.visitorData = "visitor-123"
        let withVisitor = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "search",
            body: [:],
            client: .web,
            auth: auth
        )
        #expect(withVisitor.value(forHTTPHeaderField: "X-Goog-Visitor-Id") == "visitor-123")

        let withoutVisitor = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "search",
            body: [:],
            client: .web,
            auth: .guest
        )
        #expect(withoutVisitor.value(forHTTPHeaderField: "X-Goog-Visitor-Id") == nil)
    }

    @Test("Auth headers only for login-capable clients")
    func loginGating() {
        let signedIn = AuthState(cookies: ["SID": "abc"], sapisid: "sapisid-value")
        let loginClient = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "search",
            body: [:],
            client: .web,
            auth: signedIn
        )
        #expect(loginClient.value(forHTTPHeaderField: "Cookie") == "SID=abc")
        #expect(loginClient.value(forHTTPHeaderField: "Authorization")?.hasPrefix("SAPISIDHASH ") == true)
        #expect(loginClient.value(forHTTPHeaderField: "X-Goog-AuthUser") == "0")

        let noLogin = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "player",
            body: [:],
            client: .iOS,
            auth: signedIn
        )
        #expect(noLogin.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(noLogin.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(noLogin.value(forHTTPHeaderField: "X-Goog-AuthUser") == nil)
    }

    @Test("AuthUser index follows the session's account position")
    func authUserIndex() {
        let signedIn = AuthState(
            cookies: ["SAPISID": "sapisid-value"],
            authUserIndex: 1
        )
        let request = RequestBuilder.buildRequest(
            config: .youtube,
            endpoint: "notification/modify_channel_preference",
            body: [:],
            client: .web,
            auth: signedIn
        )
        #expect(request.value(forHTTPHeaderField: "X-Goog-AuthUser") == "1")
    }

    @Test("PageId header is sent only for brand accounts and omitted for primary accounts")
    func brandAccountPageIdHeader() {
        #expect(RequestBuilder.pageId(from: nil) == nil)
        #expect(RequestBuilder.pageId(from: "123456789||") == nil)
        #expect(RequestBuilder.pageId(from: "1029384756||987654321") == "1029384756")
        #expect(RequestBuilder.pageId(from: "1029384756") == "1029384756")

        let brandAuth = AuthState(
            cookies: ["SAPISID": "sid"],
            dataSyncId: "1029384756||987654321"
        )
        let brandRequest = RequestBuilder.buildRequest(
            config: .music,
            endpoint: "browse",
            body: [:],
            client: .webRemix,
            auth: brandAuth
        )
        #expect(brandRequest.value(forHTTPHeaderField: "X-Goog-PageId") == "1029384756")

        let primaryAuth = AuthState(
            cookies: ["SAPISID": "sid"],
            dataSyncId: "987654321||"
        )
        let primaryRequest = RequestBuilder.buildRequest(
            config: .music,
            endpoint: "browse",
            body: [:],
            client: .webRemix,
            auth: primaryAuth
        )
        #expect(primaryRequest.value(forHTTPHeaderField: "X-Goog-PageId") == nil)
    }

    @Test("extractBrandAccounts parses primary and brand channels from accounts_list JSON")
    func extractBrandAccounts() {
        let json: [String: Any] = [
            "actions": [
                [
                    "openPopupAction": [
                        "popup": [
                            "multiPageMenuRenderer": [
                                "sections": [
                                    [
                                        "accountSectionListRenderer": [
                                            "contents": [
                                                [
                                                    "accountItemSectionRenderer": [
                                                        "contents": [
                                                            [
                                                                "accountItemRenderer": [
                                                                    "accountName": ["simpleText": "Natalie"],
                                                                    "channelHandle": ["simpleText": "@natalie"],
                                                                    "accountByline": ["simpleText": "No subscribers"],
                                                                    "isSelected": false,
                                                                    "serviceEndpoint": [
                                                                        "selectActiveIdentityEndpoint": [
                                                                            "supportedTokens": [
                                                                                ["datasyncIdToken": ["datasyncIdToken": "987654321||"]]
                                                                            ]
                                                                        ]
                                                                    ]
                                                                ]
                                                            ],
                                                            [
                                                                "accountItemRenderer": [
                                                                    "accountName": ["simpleText": "Music Brand"],
                                                                    "channelHandle": ["simpleText": "@musicbrand"],
                                                                    "accountByline": ["simpleText": "Brand Account"],
                                                                    "isSelected": true,
                                                                    "serviceEndpoint": [
                                                                        "selectActiveIdentityEndpoint": [
                                                                            "supportedTokens": [
                                                                                ["datasyncIdToken": ["datasyncIdToken": "1029384756||987654321"]]
                                                                            ]
                                                                        ]
                                                                    ]
                                                                ]
                                                            ]
                                                        ]
                                                    ]
                                                ]
                                            ]
                                        ]
                                    ]
                                ]
                            ]
                        ]
                    ]
                ]
            ]
        ]

        let accounts = InnerTubeClient.extractBrandAccounts(from: json)
        #expect(accounts.count == 2)
        #expect(accounts[0].name == "Natalie")
        #expect(accounts[0].pageId == nil)
        #expect(!accounts[0].isSelected)
        #expect(accounts[1].name == "Music Brand")
        #expect(accounts[1].handle == "@musicbrand")
        #expect(accounts[1].pageId == "1029384756")
        #expect(accounts[1].dataSyncId == "1029384756||987654321")
        #expect(accounts[1].isSelected)
    }
}
