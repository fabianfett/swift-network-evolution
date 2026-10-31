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

@_spi(Essentials) @_spi(ProtocolProvider) import QUICStateMachine

#if !NETWORK_NO_SWIFT_QUIC

#if IMPORT_SWIFTTLS && canImport(SwiftTLS)
#if EXPORT_SWIFTTLS
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) import SwiftTLS
#else
@_spi(SwiftTLSOptions) @_spi(SwiftTLSProtocol) @_weakLinked internal import SwiftTLS
#endif
#endif

// The connection core takes SwiftTLS's options directly. SwiftNetwork's own TLS protocol options
// remain a way to configure it.
@_spi(ProtocolProvider)
@available(Network 0.1.0, *)
extension QUICConnectionCore.Configuration {
    /// A configuration for the TLS options and the resumed transport parameters of
    /// SwiftNetwork's TLS protocol.
    public init(tlsOptions: SwiftTLSProtocol.Options) {
        self.init(
            tls: tlsOptions.tlsOptions,
            resumedTransportParameters: tlsOptions.resumedQUICTransportParameters
        )
    }

    /// ``tls`` and ``resumedTransportParameters`` as SwiftNetwork's TLS protocol options.
    public var tlsOptions: SwiftTLSProtocol.Options {
        get {
            var options = SwiftTLSProtocol.Options()
            options.tlsOptions = self.tls
            options.resumedQUICTransportParameters = self.resumedTransportParameters
            return options
        }
        set {
            self.tls = newValue.tlsOptions
            self.resumedTransportParameters = newValue.resumedQUICTransportParameters
        }
    }
}

#endif
