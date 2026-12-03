//
//  AccountInfo.swift
//  SwiftyTube
//
//  Created by 686udjie on 03/10/2026.
//

import Foundation

/// Signed-in account (from account menu).
public struct AccountInfo: Sendable, Hashable, Codable {
    public var name: String
    public var email: String?
    public var channelHandle: String?
    public var thumbnailUrl: String?
    public var channelId: String?

    public init(
        name: String,
        email: String? = nil,
        channelHandle: String? = nil,
        thumbnailUrl: String? = nil,
        channelId: String? = nil
    ) {
        self.name = name
        self.email = email
        self.channelHandle = channelHandle
        self.thumbnailUrl = thumbnailUrl
        self.channelId = channelId
    }
}

/// Brand or primary channel entry from `account/accounts_list`.
public struct BrandAccountInfo: Sendable, Hashable, Codable {
    public var name: String
    public var handle: String?
    public var byline: String?
    public var thumbnailUrl: String?
    public var dataSyncId: String?
    public var pageId: String?
    public var isSelected: Bool

    public init(
        name: String,
        handle: String? = nil,
        byline: String? = nil,
        thumbnailUrl: String? = nil,
        dataSyncId: String? = nil,
        pageId: String? = nil,
        isSelected: Bool = false
    ) {
        self.name = name
        self.handle = handle
        self.byline = byline
        self.thumbnailUrl = thumbnailUrl
        self.dataSyncId = dataSyncId
        self.pageId = pageId
        self.isSelected = isSelected
    }
}
