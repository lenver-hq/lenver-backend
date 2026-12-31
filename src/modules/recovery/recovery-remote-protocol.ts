export const MAX_RECORDS = 256;
export const MAX_OBJECT_BYTES = 16 * 1024;
export const MAX_CONTROL_BYTES = 256 * 1024;

export type PinPointer = {
  sequence: number;
  headDigest: string;
  pinVersion: string;
};

export type Checkpoint = PinPointer & {
  environmentId: string;
  recordVersions: string[];
  anchorVersion: string;
};

export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Invalid recovery protocol object');
  return value as Record<string, unknown>;
}

export function versionId(value: unknown): string {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9._-]{1,1024}$/.test(value))
    throw new Error('Invalid recovery version identifier');
  return value;
}

export function pinPointer(value: unknown): PinPointer {
  const { sequence, headDigest, pinVersion } = object(value);
  if (
    typeof sequence !== 'number' ||
    !Number.isSafeInteger(sequence) ||
    sequence < 1 ||
    sequence > MAX_RECORDS ||
    typeof headDigest !== 'string' ||
    !/^[a-f0-9]{64}$/.test(headDigest)
  )
    throw new Error('Invalid recovery pointer');
  return { sequence, headDigest, pinVersion: versionId(pinVersion) };
}

export function checkpoint(value: unknown, environmentId: string): Checkpoint {
  const input = object(value);
  const pointer = pinPointer(input);
  if (
    input.environmentId !== environmentId ||
    !Array.isArray(input.recordVersions) ||
    input.recordVersions.length !== pointer.sequence
  )
    throw new Error('Invalid recovery checkpoint scope');
  const recordVersions = input.recordVersions.map(versionId);
  const anchorVersion = versionId(input.anchorVersion);
  if (
    new Set([...recordVersions, anchorVersion, pointer.pinVersion]).size !==
    recordVersions.length + 2
  )
    throw new Error('Repeated recovery object version');
  return { ...pointer, environmentId, recordVersions, anchorVersion };
}

export function samePointer(a: PinPointer, b: PinPointer): boolean {
  return (
    a.sequence === b.sequence &&
    a.pinVersion === b.pinVersion &&
    a.headDigest === b.headDigest
  );
}

export async function boundedBody(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
): Promise<Uint8Array> {
  if (!body) throw new Error('Missing recovery response body');
  const reader = body.getReader();
  const bytes = new Uint8Array(limit);
  let length = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return bytes.subarray(0, length);
      if (length + value.length > limit) {
        await reader.cancel();
        throw new Error('Recovery body exceeds configured limit');
      }
      bytes.set(value, length);
      length += value.length;
    }
  } finally {
    reader.releaseLock();
  }
}

export async function readJson(
  message: Request | Response,
  limit = MAX_CONTROL_BYTES,
): Promise<unknown> {
  const bytes = await boundedBody(message.body, limit);
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
}
