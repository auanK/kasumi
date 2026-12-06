/**
 * Lightweight line-based diff (LCS with safe cap for large files).
 */

const MAX_DIFF_LINES = 2500

export function computeLineDiff(leftText, rightText) {
  const left = leftText === null || leftText === undefined ? [] : String(leftText).split(/\r?\n/)
  const right = rightText === null || rightText === undefined ? [] : String(rightText).split(/\r?\n/)

  if (left.length > MAX_DIFF_LINES || right.length > MAX_DIFF_LINES) {
    return {
      truncated: true,
      rows: [
        ...left.slice(0, 500).map((text, idx) => ({ type: 'del', leftLine: idx + 1, rightLine: null, text })),
        ...right.slice(0, 500).map((text, idx) => ({ type: 'add', leftLine: null, rightLine: idx + 1, text })),
      ],
    }
  }

  const rows = []
  let start = 0
  while (start < left.length && start < right.length && left[start] === right[start]) {
    rows.push({ type: 'same', leftLine: start + 1, rightLine: start + 1, text: left[start] })
    start += 1
  }

  let leftEnd = left.length
  let rightEnd = right.length
  while (leftEnd > start && rightEnd > start && left[leftEnd - 1] === right[rightEnd - 1]) {
    leftEnd -= 1
    rightEnd -= 1
  }
  if (leftEnd < left.length) {
    // Matching a suffix line earlier can change which occurrence the diff aligns.
    const suffixLines = new Set(left.slice(leftEnd))
    if (left.slice(start, leftEnd).some(line => suffixLines.has(line)) ||
        right.slice(start, rightEnd).some(line => suffixLines.has(line))) {
      leftEnd = left.length
      rightEnd = right.length
    }
  }

  const m = leftEnd - start
  const n = rightEnd - start
  // The LCS length is bounded by MAX_DIFF_LINES.
  const dp = m && n ? Array.from({ length: m + 1 }, () => new Uint16Array(n + 1)) : []

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      dp[i][j] =
        left[start + i] === right[start + j]
          ? dp[i + 1][j + 1] + 1
          : dp[i + 1][j] >= dp[i][j + 1]
            ? dp[i + 1][j]
            : dp[i][j + 1]
    }
  }

  let i = 0
  let j = 0
  while (i < m && j < n) {
    const leftIndex = start + i
    const rightIndex = start + j
    if (left[leftIndex] === right[rightIndex]) {
      rows.push({ type: 'same', leftLine: leftIndex + 1, rightLine: rightIndex + 1, text: left[leftIndex] })
      i += 1
      j += 1
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      rows.push({ type: 'del', leftLine: leftIndex + 1, rightLine: null, text: left[leftIndex] })
      i += 1
    } else {
      rows.push({ type: 'add', leftLine: null, rightLine: rightIndex + 1, text: right[rightIndex] })
      j += 1
    }
  }
  while (i < m) {
    rows.push({ type: 'del', leftLine: start + i + 1, rightLine: null, text: left[start + i] })
    i += 1
  }
  while (j < n) {
    rows.push({ type: 'add', leftLine: null, rightLine: start + j + 1, text: right[start + j] })
    j += 1
  }

  for (let i = leftEnd, j = rightEnd; i < left.length; i += 1, j += 1) {
    rows.push({ type: 'same', leftLine: i + 1, rightLine: j + 1, text: left[i] })
  }

  return { truncated: false, rows }
}
