import { describe, expect, it } from 'vitest'
import { computeLineDiff } from '../shared/lib/diff.js'
import {
  decodeHexToText,
  extractDetailDuration,
  formatBytes,
  formatDuration,
  formatDurationMs,
  formatTimestamp,
} from '../shared/lib/format.js'

describe('format utilities', () => {
  it('formats timestamps with explicit UTC offset', () => {
    const formatted = formatTimestamp(1700000000)
    expect(formatted).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2} [+-]\d{2}:\d{2}$/)
    expect(formatTimestamp(null)).toBe('—')
  })

  it('formats bytes and durations cleanly', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KiB')
    expect(formatDuration(125)).toBe('2m 05s')
    expect(formatDurationMs(420)).toBe('0.4s')
    expect(formatDurationMs(730)).toBe('0.7s')
    expect(formatDurationMs(4120)).toBe('4.1s')
    expect(formatDurationMs(134000)).toBe('2m 14s')
    expect(formatDurationMs(null)).toBe('—')
    expect(extractDetailDuration('up=0, down=0, rm=0, mv=0 (4.1 s)')).toBe('4.1s')
  })

  it('decodes hex UTF-8 strings', () => {
    expect(decodeHexToText('6b6173756d69')).toBe('kasumi')
  })
})

describe('line diff', () => {
  it('detects additions, deletions, and unchanged lines', () => {
    const res = computeLineDiff('a\nb\nc', 'a\nx\nc\nd')
    expect(res.truncated).toBe(false)
    expect(res.rows.map((r) => `${r.type}:${r.text}`)).toEqual([
      'same:a',
      'del:b',
      'add:x',
      'same:c',
      'add:d',
    ])
  })

  it('preserves line numbers around an insertion between shared lines', () => {
    expect(computeLineDiff('start\r\nend\r\nend', 'start\nnew\nend\nend')).toEqual({
      truncated: false,
      rows: [
        { type: 'same', leftLine: 1, rightLine: 1, text: 'start' },
        { type: 'add', leftLine: null, rightLine: 2, text: 'new' },
        { type: 'same', leftLine: 2, rightLine: 3, text: 'end' },
        { type: 'same', leftLine: 3, rightLine: 4, text: 'end' },
      ],
    })
  })

  it('keeps the original alignment when a suffix line also occurs earlier', () => {
    expect(computeLineDiff('start\nold\nend', 'start\nend\nend').rows).toEqual([
      { type: 'same', leftLine: 1, rightLine: 1, text: 'start' },
      { type: 'del', leftLine: 2, rightLine: null, text: 'old' },
      { type: 'same', leftLine: 3, rightLine: 2, text: 'end' },
      { type: 'add', leftLine: null, rightLine: 3, text: 'end' },
    ])
  })

  it('keeps the truncation limit for identical files', () => {
    const text = Array(2501).fill('same').join('\n')
    expect(computeLineDiff(text, text)).toMatchObject({ truncated: true })
  })
})
