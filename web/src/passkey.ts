// The browser side of a passkey as the second factor of the sign-in. It is the
// same as the script of the built-in pages (internal/page/passkey.go): the
// options of the server have their binary fields in base64url.
import { ApiError } from "./api";

function decode(text: unknown): ArrayBuffer {
  const raw = atob(String(text).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(raw, (c) => c.charCodeAt(0)).buffer;
}

function encode(bytes: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The answer of navigator.credentials.get() to the options, as the server reads it. */
export async function usePasskey(options: unknown): Promise<object> {
  const publicKey = (options as { publicKey?: { challenge?: unknown; allowCredentials?: { id: unknown }[] } } | undefined)?.publicKey;
  try {
    const credential = (await navigator.credentials.get({
      publicKey: {
        ...publicKey,
        challenge: decode(publicKey?.challenge),
        allowCredentials: (publicKey?.allowCredentials ?? []).map((c) => ({ ...c, id: decode(c.id) })),
      } as PublicKeyCredentialRequestOptions,
    })) as PublicKeyCredential;
    const response = credential.response as AuthenticatorAssertionResponse;
    return {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response: {
        authenticatorData: encode(response.authenticatorData),
        clientDataJSON: encode(response.clientDataJSON),
        signature: encode(response.signature),
        userHandle: response.userHandle ? encode(response.userHandle) : null,
      },
      clientExtensionResults: credential.getClientExtensionResults(),
    };
  } catch {
    // Cancelled, timed out, or a browser without passkeys.
    throw new ApiError(0, "passkey_cancelled");
  }
}
