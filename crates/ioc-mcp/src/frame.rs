//! `Content-Length: N\r\n\r\n{json}` 帧编解码（D6 / T-R3-03）。
//!
//! 手写 MCP stdio 帧，不引任何 MCP SDK。规范要点：
//! - 头部若干行 `Key: Value\r\n`，空行后是 `N` 字节的 JSON 体；
//! - 只认 `Content-Length`（大小写不敏感），其余头（`Content-Type` 等）忽略；
//! - 超长帧拒绝（默认 16 MiB），避免恶意/损坏输入撑爆内存；
//! - 流在头部前结束 ⇒ [`crate::McpError::Eof`]（serve 循环据此正常退出）。

use crate::McpError;
use std::io::{BufRead, Write};

/// 单帧 JSON 体上限（16 MiB）。MCP 请求/响应远小于此，超限视为协议错误。
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// 读一帧，返回 JSON 体字节（不含头部）。
///
/// 返回 `Err(McpError::Eof)` 表示对端正常关闭（serve 循环应退出）。
pub fn read_frame(r: &mut impl BufRead) -> Result<Vec<u8>, McpError> {
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;

    loop {
        let mut line = String::new();
        let read = r
            .read_line(&mut line)
            .map_err(|e| McpError::Io(e.to_string()))?;
        if read == 0 {
            // EOF：如果已经读到了头部但还没等到空行，属截断；完全没读属正常关闭。
            return Err(if saw_header {
                McpError::Frame("stream ended before header terminator".to_string())
            } else {
                McpError::Eof
            });
        }
        saw_header = true;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break; // 头部结束
        }
        if let Some((key, value)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("content-length") {
                let v = value.trim();
                let len: usize = v
                    .parse()
                    .map_err(|_| McpError::Frame(format!("invalid Content-Length: {v:?}")))?;
                content_length = Some(len);
            }
        }
        // 其它头忽略（Content-Type / X-* 等）
    }

    let len = content_length
        .ok_or_else(|| McpError::Frame("missing Content-Length header".to_string()))?;
    if len > MAX_FRAME_BYTES {
        return Err(McpError::Frame(format!(
            "frame too large: {len} > {MAX_FRAME_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .map_err(|e| McpError::Frame(format!("short body (wanted {len} bytes): {e}")))?;
    Ok(body)
}

/// 写一帧（头 + 体），并 flush。
pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> Result<(), McpError> {
    write!(w, "Content-Length: {}\r\n\r\n", payload.len())
        .map_err(|e| McpError::Io(e.to_string()))?;
    w.write_all(payload)
        .map_err(|e| McpError::Io(e.to_string()))?;
    w.flush().map_err(|e| McpError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_write_then_read() {
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, br#"{"jsonrpc":"2.0"}"#).unwrap();
        assert!(buf.starts_with(b"Content-Length: 17\r\n\r\n"));
        let mut cursor = Cursor::new(buf);
        let body = read_frame(&mut cursor).unwrap();
        assert_eq!(body, br#"{"jsonrpc":"2.0"}"#);
    }

    #[test]
    fn ignores_other_headers_and_is_case_insensitive() {
        let raw = b"content-length: 2\r\nContent-Type: application/json\r\n\r\n{}";
        let mut cursor = Cursor::new(raw.to_vec());
        assert_eq!(read_frame(&mut cursor).unwrap(), b"{}");
    }

    #[test]
    fn fragmented_read_across_calls() {
        // 两个连续帧，验证第一帧只消费自己的字节、不吞下一帧。
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, b"{\"a\":1}").unwrap();
        write_frame(&mut buf, b"{\"b\":2}").unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_frame(&mut cursor).unwrap(), b"{\"a\":1}");
        assert_eq!(read_frame(&mut cursor).unwrap(), b"{\"b\":2}");
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Eof)));
    }

    #[test]
    fn missing_content_length_is_error() {
        let raw = b"Content-Type: text/plain\r\n\r\n{}";
        let mut cursor = Cursor::new(raw.to_vec());
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Frame(m)) if m.contains("missing")));
    }

    #[test]
    fn invalid_content_length_is_error() {
        let raw = b"Content-Length: abc\r\n\r\n{}";
        let mut cursor = Cursor::new(raw.to_vec());
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Frame(m)) if m.contains("invalid")));
    }

    #[test]
    fn oversized_frame_is_rejected() {
        let raw = format!("Content-Length: {}\r\n\r\n", MAX_FRAME_BYTES + 1);
        let mut cursor = Cursor::new(raw.into_bytes());
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Frame(m)) if m.contains("too large")));
    }

    #[test]
    fn short_body_is_error() {
        let raw = b"Content-Length: 100\r\n\r\n{}";
        let mut cursor = Cursor::new(raw.to_vec());
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Frame(m)) if m.contains("short body")));
    }

    #[test]
    fn eof_before_any_header_is_clean_close() {
        let mut cursor = Cursor::new(Vec::new());
        assert!(matches!(read_frame(&mut cursor), Err(McpError::Eof)));
    }
}
