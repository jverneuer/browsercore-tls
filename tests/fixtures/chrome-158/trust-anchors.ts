/**
 * The captured `trust_anchors` (0xCA34) body real Chrome 158 sends: 186 bytes,
 * byte-identical across all 39 connections of the local-sink capture.
 *
 * Single source of truth for the two tests that pin this body:
 * `clienthello-opaque-extensions.test.ts` (emission) and
 * `clienthello-chrome158-capture.test.ts` (T1). T1 asserts its fixture copy
 * against THIS literal, so the fixture cannot be both input and oracle — a
 * flipped nibble in `connection-0.json` fails the assertion below before the
 * builder's output is compared.
 */

export const TRUST_ANCHORS_BODY = new Uint8Array(
    Buffer.from(
        "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f",
        "hex",
    ),
);
