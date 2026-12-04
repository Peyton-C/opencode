export * as Mime from "./mime.js"

import { Media } from "@opencode/ai/effect"

/**
 * Sniff a media type from magic bytes, then let the path's extension refine it. The extension never decides a type on
 * its own: unknown text stays `text/plain` and unknown binary stays `application/octet-stream`, which callers rely on.
 */
export function detect(bytes: Uint8Array, path?: string) {
  const sniffed = detectMedia(bytes)
  if (sniffed === undefined) return isText(bytes) ? "text/plain" : "application/octet-stream"
  // `.m4a`/`.aac` only refine an `isom` brand the sniffer already matched; the `??` keeps the branch typed `string`,
  // because `fileMediaType` is declared `string | undefined`.
  return path === undefined ? sniffed : (Media.fileMediaType(bytes, path) ?? sniffed)
}

export function detectMedia(bytes: Uint8Array) {
  const sniffed = Media.detectMediaType(bytes)
  // Matroska shares EBML's signature; only WebM's header names its DocType `webm`.
  if (sniffed === "video/webm") return ascii(bytes, 0, Math.min(bytes.length, 64)).includes("webm") ? sniffed : undefined
  if (sniffed !== undefined) return sniffed
  // Some PDFs carry a text preamble before the header, which the leading-byte sniffer cannot see.
  const pdf = ascii(bytes, 0, 1024).search(/%PDF-\d\.\d\s*%[\x80-\xff]{4}/)
  if (pdf > 0 && isText(bytes.subarray(0, pdf)) && !isText(bytes)) return "application/pdf"
  return undefined
}

export const isTextual = (mime: string) =>
  !mime ||
  mime.startsWith("text/") ||
  mime === "application/json" ||
  mime.endsWith("+json") ||
  mime === "application/xml" ||
  mime.endsWith("+xml") ||
  mime === "application/javascript" ||
  mime === "application/x-javascript"

function isText(bytes: Uint8Array) {
  if (bytes.length === 0) return true
  if (bytes.includes(0)) return false
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(bytes, { stream: true })
  } catch {
    return false
  }
  const controls = bytes.reduce((count, byte) => count + Number(byte < 9 || (byte > 13 && byte < 32)), 0)
  return controls / bytes.length <= 0.3
}

function ascii(bytes: Uint8Array, start: number, end: number) {
  return String.fromCharCode(...bytes.subarray(start, end))
}
