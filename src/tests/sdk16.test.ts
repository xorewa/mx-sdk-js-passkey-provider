import { randomBytes, webcrypto } from 'crypto';
import { TextEncoder } from 'util';
import {
  Address,
  Message,
  MessageComputer,
  Transaction,
  TransactionComputer,
  UserVerifier,
  UserSigner
} from '@multiversx/sdk-core';
import {
  PASSKEY_AUTHENTICATE_ENDPOINT,
  PASSKEY_REGISTER_ENDPOINT
} from '../constants';
import { client } from '../lib/webauthn-prf';
import { PasskeyProvider } from '../passkeyProvider';

jest.mock('../lib/webauthn-prf', () => ({
  client: { register: jest.fn(), authenticate: jest.fn() }
}));

describe('SDK core 16 passkey signing compatibility', () => {
  const provider = PasskeyProvider.getInstance();
  const output = Uint8Array.from(randomBytes(32));
  const mockRegister = client.register as jest.Mock;
  const mockAuthenticate = client.authenticate as jest.Mock;
  const origin = 'https://tools.example.test';
  const get = jest.spyOn(provider['axiosInstance'], 'get');
  const post = jest.spyOn(provider['axiosInstance'], 'post');
  let account: Address;
  beforeAll(() => {
    Object.defineProperty(window.crypto, 'subtle', {
      configurable: true,
      value: webcrypto.subtle
    });
    Object.assign(global, { TextEncoder });
  });
  beforeEach(async () => {
    jest.clearAllMocks();
    await provider.init();
    await provider.logout();
    provider.setPasskeyServiceUrl(origin);
    account = Address.newFromBech32(
      (await provider.getUserKeyPair(output)).publicKey
    );
    const registrationResponse = {
      id: 'fixture-credential',
      clientExtensionResults: { prf: { results: { first: output } } }
    };
    const authenticationResponse = {
      id: 'fixture-credential',
      clientExtensionResults: { prf: { results: { first: output } } }
    };
    mockRegister.mockResolvedValue({
      registration: { extensionResults: output },
      registrationResponse
    });
    mockAuthenticate.mockResolvedValue({
      authentication: { extensionResults: output },
      authenticationResponse
    });
    get.mockResolvedValue({ data: { challenge: 'fixture-challenge' } });
    post.mockResolvedValue({ data: { isVerified: true } });
  });
  afterEach(async () => {
    await provider.logout();
    expect(provider['keyPair']).toBeUndefined();
  });

  it('creates the deterministic SDK 16 account and signs Native Auth without transmitting PRF output', async () => {
    const token = 'synthetic-native-auth-token';
    const result = await provider.createAccount({
      walletName: 'Fixture',
      token
    });
    expect(result.address).toBe(account.toBech32());
    const data = Buffer.from(result.address + token + '{}');
    expect(
      await UserVerifier.fromAddress(account).verify(
        new MessageComputer().computeBytesForSigning(
          new Message({ address: account, data })
        ),
        Buffer.from(result.signature!, 'hex')
      )
    ).toBe(true);
    expect(post.mock.calls[0][0]).toBe(origin + PASSKEY_REGISTER_ENDPOINT);
    expect(post.mock.calls[0][1]).toEqual({
      registrationResponse: {
        id: 'fixture-credential',
        clientExtensionResults: {}
      },
      challenge: 'fixture-challenge',
      passKeyId: account.toBech32()
    });
    expect(provider['keyPair']).toBeUndefined();
  });

  it('performs a fresh assertion for each batch and signs exact SDK 16 transactions', async () => {
    await provider.login();
    const receiver = Address.newFromHex('02'.repeat(32));
    const tx = new Transaction({
      sender: account,
      receiver,
      nonce: 7n,
      value: 100n,
      gasLimit: 5000000n,
      chainID: 'D',
      data: new Uint8Array([1, 2, 255])
    });
    const guarded = new Transaction({
      sender: account,
      receiver,
      nonce: 8n,
      value: 90n,
      gasLimit: 5500000n,
      chainID: 'D',
      version: 2,
      options: 2,
      guardian: Address.newFromHex('03'.repeat(32))
    });
    const signed = await provider.signTransactions([tx, guarded]);
    expect(signed).toEqual([tx, guarded]);
    for (const item of signed) {
      expect(
        await UserVerifier.fromAddress(account).verify(
          new TransactionComputer().computeBytesForSigning(item),
          item.signature
        )
      ).toBe(true);
    }
    expect(mockAuthenticate).toHaveBeenCalledTimes(2);
    expect(post.mock.calls[1][0]).toBe(origin + PASSKEY_AUTHENTICATE_ENDPOINT);
    expect(post.mock.calls[1][1]).toEqual({
      authenticationResponse: {
        id: 'fixture-credential',
        clientExtensionResults: {}
      },
      challenge: 'fixture-challenge',
      passKeyId: account.toBech32()
    });
    expect(provider['keyPair']).toBeUndefined();
    expect(await provider.signTransaction(tx)).toBe(tx);
    expect(mockAuthenticate).toHaveBeenCalledTimes(3);
  });

  it.each([
    new Uint8Array([0, 255, 128, 1]),
    new TextEncoder().encode('hello')
  ])('preserves the exact bytes of an arbitrary message', async (data) => {
    await provider.login();
    const message = new Message({ data, address: account });
    expect(await provider.signMessage(message)).toBe(message);
    expect(
      await UserVerifier.fromAddress(account).verify(
        new MessageComputer().computeBytesForSigning(message),
        message.signature!
      )
    ).toBe(true);
    expect(message.data).toEqual(data);
    expect(provider['keyPair']).toBeUndefined();
  });

  it('rejects a different credential while signing and clears state on logout', async () => {
    await provider.login();
    mockAuthenticate.mockResolvedValueOnce({
      authentication: { extensionResults: Uint8Array.from(randomBytes(32)) },
      authenticationResponse: {}
    });
    await expect(
      provider.signMessage(
        new Message({ data: new Uint8Array([1]), address: account })
      )
    ).rejects.toThrow();
    expect(provider['keyPair']).toBeUndefined();
    await provider.setUserKeyPair(output);
    await provider.logout();
    expect(provider['keyPair']).toBeUndefined();
    expect(await provider.getAddress()).toBe('');
  });

  it('rejects unverified assertions and registrations without keeping key material', async () => {
    post.mockResolvedValueOnce({ data: { isVerified: false } });
    await expect(
      provider.createAccount({ walletName: 'Fixture' })
    ).rejects.toThrow();
    post.mockResolvedValueOnce({ data: { isVerified: false } });
    await expect(provider.login()).rejects.toThrow();
    expect(provider['keyPair']).toBeUndefined();
  });
  it('clears stale token signatures and disconnects without leaving derived key material', async () => {
    expect(provider.setAddress(account.toBech32())).toBe(provider);
    expect(await provider.isConnected()).toBe(true);
    expect(provider.isInitialized()).toBe(true);
    const first = await provider.login({ token: 'synthetic-token' });
    expect(first.signature).toHaveLength(128);
    const second = await provider.login();
    expect(second.signature).toBeUndefined();
    await provider.setUserKeyPair(output);
    expect(provider.cancelAction()).toBe(true);
    expect(provider['keyPair']).toBeUndefined();
  });

  it('rejects signing if the key becomes unavailable and does not send another request', async () => {
    const mock = jest
      .spyOn(provider as any, 'ensureConnected')
      .mockResolvedValue(undefined);
    try {
      await expect(provider.login()).rejects.toThrow(
        'Could not retrieve key pair'
      );
      await expect(
        provider.signMessage(
          new Message({ data: new Uint8Array([1]), address: account })
        )
      ).rejects.toThrow('Unable to sign message');
      const tx = new Transaction({
        sender: account,
        receiver: Address.newFromHex('03'.repeat(32)),
        gasLimit: 50000n,
        chainID: 'D'
      });
      await expect(provider.signTransaction(tx)).rejects.toThrow(
        'Private key missing'
      );
      expect(post).not.toHaveBeenCalled();
      expect(provider['keyPair']).toBeUndefined();
    } finally {
      mock.mockRestore();
    }
  });

  it('clears derived key material if an in-flight verification is cancelled', async () => {
    post.mockImplementationOnce(async () => {
      provider.cancelAction();
      return { data: { isVerified: true } };
    });
    await expect(
      provider.createAccount({ walletName: 'Fixture' })
    ).rejects.toThrow();
    expect(provider['keyPair']).toBeUndefined();
    post.mockImplementationOnce(async () => {
      provider.cancelAction();
      return { data: { isVerified: true } };
    });
    await expect(provider.login()).rejects.toThrow();
    expect(provider['keyPair']).toBeUndefined();
  });

  it('rejects a missing service URL before performing an assertion', async () => {
    provider.setPasskeyServiceUrl('');
    await expect(provider.login()).rejects.toThrow(
      'Passkey service URL is not set.'
    );
    expect(mockAuthenticate).not.toHaveBeenCalled();
  });
  it('rejects a missing Native Auth signature and clears the key', async () => {
    const spy = jest
      .spyOn(provider as any, 'signMessageWithPrivateKey')
      .mockResolvedValue(new Message({ data: new Uint8Array([1]) }));
    try {
      await expect(
        provider.login({ token: 'synthetic-token' })
      ).rejects.toThrow('Could not sign token');
      expect(provider['keyPair']).toBeUndefined();
    } finally {
      spy.mockRestore();
    }
  });

  it('reports non-Error failures without returning any signing material', () => {
    expect(() =>
      provider.handlePasskeyErrors({ error: 'fixture', operation: 'Test' })
    ).toThrow('Test failed: Unknown error');
  });

  it('exposes the retained user existence API without creating wallet material', async () => {
    expect(await provider.isExistingUser('fixture')).toBe(false);
    window.localStorage.setItem('fixture', 'fixture-present');
    expect(await provider.isExistingUser('fixture')).toBe(true);
    window.localStorage.removeItem('fixture');
  });
  it('cancels an in-flight cryptographic signature without mutating transaction or message', async () => {
    await provider.login();
    const tx = new Transaction({
      sender: account,
      receiver: Address.newFromHex('02'.repeat(32)),
      gasLimit: 50000n,
      chainID: 'D'
    });
    const message = new Message({
      data: new Uint8Array([1]),
      address: account
    });
    const originalSign = UserSigner.prototype.sign;
    const spy = jest
      .spyOn(UserSigner.prototype, 'sign')
      .mockImplementation(async function (this: UserSigner, bytes) {
        const actualSignature = await originalSign.call(this, bytes);
        provider.cancelAction();
        return actualSignature;
      });
    try {
      await expect(provider.signTransactions([tx])).rejects.toThrow('canceled');
      expect(tx.signature.length).toBe(0);
      expect(provider['keyPair']).toBeUndefined();
      await expect(provider.signMessage(message)).rejects.toThrow('canceled');
      expect(message.signature).toBeUndefined();
      expect(provider['keyPair']).toBeUndefined();
      await provider.logout();
      await expect(provider.login({ token: 'fixture' })).rejects.toThrow(
        /cancel/i
      );
      expect(await provider.getAddress()).toBe('');
      expect(provider['keyPair']).toBeUndefined();
    } finally {
      spy.mockRestore();
    }
  });

  it('clears a prior derived key even if account registration fails before verification', async () => {
    await provider.setUserKeyPair(output);
    provider.setPasskeyServiceUrl('');
    await expect(
      provider.createAccount({ walletName: 'Fixture' })
    ).rejects.toThrow('Passkey service URL is not set');
    expect(provider['keyPair']).toBeUndefined();
  });
  it('rejects an incomplete single-transaction result', async () => {
    const tx = new Transaction({
      sender: account,
      receiver: Address.newFromHex('02'.repeat(32)),
      gasLimit: 50000n,
      chainID: 'D'
    });
    const spy = jest
      .spyOn(provider, 'signTransactions')
      .mockResolvedValueOnce([]);
    try {
      await expect(provider.signTransaction(tx)).rejects.toThrow(
        'Cannot sign single transaction'
      );
      expect(tx.signature.length).toBe(0);
    } finally {
      spy.mockRestore();
    }
  });
});
