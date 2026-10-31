//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of Swift project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if !NETWORK_NO_SWIFT_QUIC

// https://www.rfc-editor.org/rfc/rfc9001.html#name-retry-packet-integrity
@available(Network 0.1.0, *)
package struct QUICPseudoRetry: ~Copyable {
    package static func assemble(
        firstByte: UInt8,
        version: QUICVersion,
        destinationCID: QUICConnectionID,
        sourceCID: QUICConnectionID,
        originalDCID: QUICConnectionID,
        token: [UInt8]
    ) -> [UInt8] {
        Serializer.serialize { serializer in
            serializer.connectionID(originalDCID)
            serializer.uint8(firstByte)
            serializer.uint32NetworkByteOrder(version.rawValue)
            serializer.connectionID(destinationCID)
            serializer.connectionID(sourceCID)
            serializer.buffer(token)
        }
    }
}

#endif
