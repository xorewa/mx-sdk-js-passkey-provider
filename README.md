# mx-sdk-js-passkey-provider

Signing provider for dApps: Passkey Provider. 

Documentation is available on [docs.multiversx.com](https://docs.multiversx.com/sdk-and-tools/sdk-js/sdk-js-signing-providers), while an integration example can be found [here](https://github.com/multiversx/mx-sdk-js-examples/tree/main/signing-providers).

Note that **we recommend using [sdk-dapp](https://github.com/multiversx/mx-sdk-dapp)** instead of integrating the signing provider on your own.

## Distribution

[npm](https://www.npmjs.com/package/@multiversx/mx-sdk-js-passkey-provider)

## Installation

`sdk-passkey-provider` is delivered via [npm](https://www.npmjs.com/package/@multiversx/sdk-passkey-provider), therefore it can be installed as follows:

```
npm install @multiversx/sdk-passkey-provider
```

### Building the library

In order to compile the library, run the following:

```
npm install
npm run compile
```

## Xorewa development branch

The SDK 16 candidate uses `@multiversx/sdk-core@16.1.0` in development
and verifies its real transaction and message signatures. Existing WebAuthn
PRF/HKDF derivation semantics are retained. Public credential responses use
canonical unpadded base64url, and failed/cancelled operations clear derived
key material. The fork's package is marked private until its owner approves
a distribution release. The development CI runs compile, peer checks, lint,
and tests only; it does not publish.
