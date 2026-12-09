import { createHash, randomBytes, webcrypto } from 'crypto';
import { TextEncoder } from 'util';
import { client, utils } from '../lib/webauthn-prf';
import type { AuthType } from '../lib/webauthn-prf/types';

describe('WebAuthn browser request and response encoding', () => {
  const bytes = (value: number[]) => Uint8Array.from(value).buffer;
  const prf = Uint8Array.from(randomBytes(32));
  const rawId = bytes([251, 255]);
  const challenge = 'AQID';
  const isLocal = jest.fn();
  const create = jest.fn();
  const get = jest.fn();
  const debug = jest.spyOn(console, 'debug').mockImplementation();
  const registration = () => ({
    id: 'fixture-id',
    rawId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    getClientExtensionResults: () => ({
      prf: { results: { first: prf.buffer } }
    }),
    response: {
      getPublicKey: () => bytes([1, 2, 3]),
      getPublicKeyAlgorithm: () => -7,
      getAuthenticatorData: () => bytes([4, 5]),
      clientDataJSON: bytes([6, 7]),
      attestationObject: bytes([8, 9])
    }
  });
  const assertion = () => ({
    id: 'fixture-id',
    rawId,
    type: 'public-key',
    getClientExtensionResults: () => ({
      prf: { results: { first: prf.buffer } }
    }),
    response: {
      authenticatorData: bytes([4, 5]),
      clientDataJSON: bytes([6, 7]),
      signature: bytes([8, 9]),
      userHandle: null
    }
  });
  beforeAll(() => {
    Object.assign(global, { TextEncoder });
    Object.defineProperty(window.crypto, 'randomUUID', {
      configurable: true,
      value: webcrypto.randomUUID.bind(webcrypto)
    });
    Object.defineProperty(window.crypto, 'subtle', {
      configurable: true,
      value: webcrypto.subtle
    });
    Object.defineProperty(window, 'PublicKeyCredential', {
      configurable: true,
      value: { isUserVerifyingPlatformAuthenticatorAvailable: isLocal }
    });
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: { create, get }
    });
  });
  beforeEach(() => {
    jest.clearAllMocks();
    isLocal.mockResolvedValue(true);
    create.mockResolvedValue(registration());
    get.mockResolvedValue(assertion());
  });
  afterAll(() => debug.mockRestore());

  it('round-trips canonical unpadded base64url and byte helpers', async () => {
    expect(utils.isBase64url(challenge)).toBe(true);
    expect(utils.isBase64url('!')).toBe(false);
    expect(utils.toBase64url(rawId)).toBe('-_8');
    expect(utils.parseBase64url('-_8')).toEqual(rawId);
    expect(utils.toBuffer('ab')).toEqual(bytes([97, 98]));
    expect(utils.parseBuffer(bytes([97, 98]))).toBe('ab');
    expect(utils.bufferToHex(rawId)).toBe('fbff');
    expect(utils.concatenateBuffers(bytes([1]), bytes([2]))).toEqual(
      new Uint8Array([1, 2])
    );
    expect(Buffer.from(await utils.sha256(rawId)).toString('hex')).toBe(
      createHash('sha256').update(Buffer.from(rawId)).digest('hex')
    );
    expect(utils.randomChallenge()).toMatch(/^[a-f\d-]{36}$/);
  });

  it('creates a resident verified platform credential and encodes its public response', async () => {
    expect(client.isAvailable()).toBe(true);
    expect(await client.isLocalAuthenticator()).toBe(true);
    const result = await client.register('Fixture', challenge, {
      debug: true,
      attestation: true,
      timeout: 1200,
      userVerification: 'required'
    });
    const options = create.mock.calls[0][0].publicKey;
    expect(options.challenge).toEqual(bytes([1, 2, 3]));
    expect(options.rp.id).toBe('localhost');
    expect(options.authenticatorSelection).toEqual({
      residentKey: 'required',
      requireResidentKey: true,
      userVerification: 'required',
      authenticatorAttachment: 'platform'
    });
    expect(options.timeout).toBe(1200);
    expect(result.registration.credential.algorithm).toBe('ES256');
    expect(result.registration.extensionResults).toEqual(prf);
    expect(result.registration.attestationData).toBe('CAk');
    expect(result.registrationResponse.id).toBe('-_8');
    expect(result.registrationResponse.rawId).toBe('-_8');
    expect(debug).not.toHaveBeenCalledWith(
      expect.objectContaining({ getClientExtensionResults: expect.anything() })
    );

    create.mockResolvedValueOnce({
      ...registration(),
      response: {
        ...registration().response,
        getPublicKeyAlgorithm: () => -257
      }
    });
    expect(
      (await client.register('Fixture', challenge)).registration.credential
        .algorithm
    ).toBe('RS256');
  });

  it('handles unsupported and cancelled registrations without a result', async () => {
    await expect(client.register('Fixture', '!')).rejects.toThrow('Base64url');
    create.mockResolvedValueOnce(null);
    await expect(client.register('Fixture', challenge)).rejects.toThrow(
      'cancelled'
    );
    create.mockResolvedValueOnce({
      ...registration(),
      authenticatorAttachment: 'cross-platform'
    });
    await expect(client.register('Fixture', challenge)).rejects.toThrow(
      'Cross Platform'
    );
    create.mockResolvedValueOnce({
      ...registration(),
      response: { ...registration().response, getPublicKey: () => null }
    });
    await expect(client.register('Fixture', challenge)).rejects.toThrow(
      'public key'
    );
    create.mockResolvedValueOnce({
      ...registration(),
      response: { ...registration().response, getPublicKeyAlgorithm: () => 0 }
    });
    await expect(client.register('Fixture', challenge)).rejects.toThrow(
      'algorithm'
    );
    create.mockResolvedValueOnce({
      ...registration(),
      response: { ...registration().response, getPublicKeyAlgorithm: () => 42 }
    });
    await expect(client.register('Fixture', challenge)).rejects.toThrow(
      'Unknown algorithm'
    );
    isLocal.mockResolvedValueOnce(false);
    await client.register('Fixture', challenge);
    expect(
      create.mock.calls.at(-1)[0].publicKey.authenticatorSelection
        .authenticatorAttachment
    ).toBe('cross-platform');
    isLocal.mockRejectedValueOnce(new Error('policy'));
    await client.register('Fixture', challenge);
    expect(
      create.mock.calls.at(-1)[0].publicKey.authenticatorSelection
        .authenticatorAttachment
    ).toBeUndefined();
  });

  it.each<[AuthType, string[]]>([
    ['local', ['internal']],
    ['extern', ['hybrid', 'usb', 'ble', 'nfc']],
    ['roaming', ['hybrid', 'usb', 'ble', 'nfc']],
    ['both', ['internal', 'hybrid', 'usb', 'ble', 'nfc']],
    ['auto', ['internal']]
  ])(
    'uses %s authenticator transport hint and returns a canonical assertion',
    async (type, transports) => {
      const result = await client.authenticate(['-_8'], challenge, {
        authenticatorType: type,
        debug: true,
        userVerification: 'required',
        timeout: 700
      });
      const options = get.mock.calls[0][0].publicKey;
      expect(options.allowCredentials).toEqual([
        { id: rawId, type: 'public-key', transports }
      ]);
      expect(options.userVerification).toBe('required');
      expect(options.timeout).toBe(700);
      expect(result.authentication.extensionResults).toEqual(prf);
      expect(result.authenticationResponse.id).toBe('-_8');
      expect(result.authenticationResponse.response.userHandle).toBeNull();
    }
  );

  it('handles optional user handle, cancellation and device capability fallback', async () => {
    await expect(client.authenticate([], '!')).rejects.toThrow('Base64url');
    get.mockResolvedValueOnce(null);
    await expect(client.authenticate([], challenge)).rejects.toThrow(
      'cancelled'
    );
    isLocal.mockResolvedValueOnce(false);
    get.mockResolvedValueOnce({
      ...assertion(),
      response: { ...assertion().response, userHandle: bytes([1]) }
    });
    const result = await client.authenticate(['-_8'], challenge);
    expect(
      get.mock.calls.at(-1)[0].publicKey.allowCredentials[0].transports
    ).toEqual(['hybrid', 'usb', 'ble', 'nfc']);
    expect(result.authenticationResponse.response.userHandle).toBe('AQ');
    isLocal.mockRejectedValueOnce(new Error('policy'));
    await client.authenticate(['-_8'], challenge);
    expect(
      get.mock.calls.at(-1)[0].publicKey.allowCredentials[0].transports
    ).toEqual(['internal', 'hybrid', 'usb', 'ble', 'nfc']);
  });
});
