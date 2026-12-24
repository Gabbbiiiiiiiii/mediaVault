import { describe, expect, it } from 'vitest';
import {
  buildR2Key,
  classifyMime,
  isSafeInlineMime,
  sanitizeFileName,
  verifyFileMagicBytes,
} from '../magic-bytes';

const enc = (s: string) => new TextEncoder().encode(s);

describe('magic-bytes verification & content handling', () => {
  it('accepts genuine raster images, videos, PDF, ZIP, and plain text', () => {
    expect(verifyFileMagicBytes(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00]), 'image/jpeg')).toEqual({
      valid: true,
      verifiedMime: 'image/jpeg',
    });

    expect(
      verifyFileMagicBytes(
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]),
        'image/png'
      )
    ).toEqual({ valid: true, verifiedMime: 'image/png' });

    expect(
      verifyFileMagicBytes(
        new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50]),
        'image/webp'
      )
    ).toEqual({ valid: true, verifiedMime: 'image/webp' });

    const mp4 = new Uint8Array([
      0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d,
    ]);
    expect(verifyFileMagicBytes(mp4, 'video/mp4')).toEqual({
      valid: true,
      verifiedMime: 'video/mp4',
    });

    expect(verifyFileMagicBytes(enc('%PDF-1.7\n1 0 obj'), 'application/pdf')).toEqual({
      valid: true,
      verifiedMime: 'application/pdf',
    });

    expect(
      verifyFileMagicBytes(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00]), 'application/zip')
    ).toEqual({ valid: true, verifiedMime: 'application/zip' });

    expect(verifyFileMagicBytes(enc('id,name\n1,alice\n'), 'text/csv')).toEqual({
      valid: true,
      verifiedMime: 'text/csv',
    });
  });

  it('rejects SVG, HTML, and script payloads spoofed as images or text', () => {
    const svg = enc('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>');
    expect(verifyFileMagicBytes(svg, 'image/jpeg').valid).toBe(false);
    expect(verifyFileMagicBytes(svg, 'text/plain').valid).toBe(false);

    const html = enc('<!DOCTYPE html><html><script>alert(1)</script></html>');
    expect(verifyFileMagicBytes(html, 'image/png').valid).toBe(false);
    expect(verifyFileMagicBytes(html, 'text/plain').valid).toBe(false);
  });

  it('rejects executable binaries and declared-vs-actual MIME mismatches', () => {
    // Windows PE / MZ header
    expect(verifyFileMagicBytes(new Uint8Array([0x4d, 0x5a, 0x90, 0x00]), 'application/zip').valid).toBe(
      false
    );
    // Linux ELF header
    expect(verifyFileMagicBytes(new Uint8Array([0x7f, 0x45, 0x4c, 0x46]), 'image/png').valid).toBe(
      false
    );
    // PDF bytes declared as JPEG
    expect(verifyFileMagicBytes(enc('%PDF-1.7'), 'image/jpeg').valid).toBe(false);
    // Disallowed MIME type
    expect(verifyFileMagicBytes(enc('<svg/>'), 'image/svg+xml').valid).toBe(false);
    expect(classifyMime('image/svg+xml')).toBeNull();
  });

  it('allows inline serving ONLY for verified raster images and videos', () => {
    expect(isSafeInlineMime('image/jpeg')).toBe(true);
    expect(isSafeInlineMime('image/webp')).toBe(true);
    expect(isSafeInlineMime('video/mp4')).toBe(true);
    expect(isSafeInlineMime('application/pdf')).toBe(false);
    expect(isSafeInlineMime('application/zip')).toBe(false);
    expect(isSafeInlineMime('text/plain')).toBe(false);
    expect(isSafeInlineMime('image/svg+xml')).toBe(false);
    expect(isSafeInlineMime('text/html')).toBe(false);
  });

  it('prevents path traversal and header injection in keys and filenames', () => {
    const uid = 'firebase_user_123';
    const uuid = '11111111-2222-4333-8444-555555555555';
    expect(buildR2Key(uid, uuid)).toBe(`users/${uid}/${uuid}`);
    expect(buildR2Key(uid, uuid, 'thumb')).toBe(`thumbs/${uid}/${uuid}.webp`);

    expect(() => buildR2Key('../admin', uuid)).toThrow();
    expect(() => buildR2Key(uid, '../../../etc/passwd')).toThrow();

    expect(sanitizeFileName('../../evil\r\nSet-Cookie: a=b.jpg')).not.toContain('..');
    expect(sanitizeFileName('../../evil\r\nSet-Cookie: a=b.jpg')).not.toContain('\r');
    expect(sanitizeFileName('../../evil\r\nSet-Cookie: a=b.jpg')).not.toContain('\n');
    expect(sanitizeFileName('../../evil\r\nSet-Cookie: a=b.jpg')).not.toContain('/');
  });
});
