// The Stellar SDK expects Node's Buffer in some code paths.
import { Buffer } from "buffer";
(globalThis as unknown as { Buffer: typeof Buffer }).Buffer ??= Buffer;
