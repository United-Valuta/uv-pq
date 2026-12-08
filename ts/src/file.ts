// File helpers on top of sealStream/openStream (SPEC §6.2): multi-GB files with bounded memory.
// The output only appears under its final name after the whole operation succeeded; on any error
// the temporary file is removed. For openFile this means no plaintext is left behind unless every
// record authenticated and the final record was seen (no truncated, reordered or extended input).

import { createReadStream, createWriteStream } from 'node:fs';
import { rename, rm } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import type { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { CHUNK_LOG2, openStream, sealStream } from './envelope.ts';
import type { ByteSource, OpenOptions, StreamSealOptions } from './envelope.ts';

const HIGH_WATER = 1 << CHUNK_LOG2;

async function toFile(outPath: string, produce: () => AsyncIterable<Buffer>): Promise<void> {
  const tmp = `${outPath}.partial-${randomBytes(6).toString('hex')}`;
  try {
    await pipeline(produce, createWriteStream(tmp, { flags: 'wx', mode: 0o600 }));
    await rename(tmp, outPath);
  } catch (e) {
    await rm(tmp, { force: true });
    throw e;
  }
}

function input(inPath: string | Readable): ByteSource {
  return typeof inPath === 'string' ? createReadStream(inPath, { highWaterMark: HIGH_WATER }) : inPath;
}

/** Seals a file (or a readable, e.g. process.stdin) into a v2 envelope file. */
export async function sealFile(inPath: string | Readable, outPath: string, opts: StreamSealOptions): Promise<void> {
  await toFile(outPath, () => sealStream(input(inPath), opts));
}

/** Opens a v2, unsigned envelope file. outPath is written only if the whole envelope authenticates. */
export async function openFile(inPath: string | Readable, outPath: string, opts: OpenOptions): Promise<void> {
  await toFile(outPath, () => openStream(input(inPath), opts));
}
