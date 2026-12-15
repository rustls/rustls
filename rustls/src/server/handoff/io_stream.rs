//! Blocking I/O for enrolled sockets and the private control connection.
//!
//! Keep the buffers and their connection under one owner. The caller must
//! never be able to substitute another connection, transport or buffer.

use alloc::vec::Vec;
use std::io::{self, Read, Write};

use crate::{Connection, SideData, Tcp, TlsInputBuffer, VecInput};

pub(super) struct Stream<S: SideData, T> {
    pub(super) conn: Connection<S, Tcp>,
    pub(super) sock: T,
    input: VecInput,
    plaintext: Vec<u8>,
    pub(super) output: Vec<u8>,
}

impl<S: SideData, T: Read + Write> Stream<S, T> {
    pub(super) fn new(conn: Connection<S, Tcp>, sock: T, output: Vec<u8>) -> Self {
        Self {
            conn,
            sock,
            input: VecInput::default(),
            plaintext: Vec::new(),
            output,
        }
    }

    pub(super) fn is_idle(&mut self) -> bool {
        !self.conn.is_handshaking()
            && !self
                .conn
                .common
                .recv
                .has_received_close_notify
            && !self.input.has_seen_eof()
            && self.input.slice_mut().is_empty()
            && self.plaintext.is_empty()
            && self.output.is_empty()
    }

    pub(super) fn complete_io(&mut self) -> io::Result<(usize, usize)> {
        let mut read = 0;
        let mut written = 0;
        loop {
            written += self.drain_output()?;
            if !self.conn.is_handshaking()
                && (read != 0
                    || written != 0
                    || !self.plaintext.is_empty()
                    || self
                        .conn
                        .common
                        .recv
                        .has_received_close_notify)
            {
                return Ok((read, written));
            }

            let n = self.input.read(&mut self.sock)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            read += n;
            self.conn
                .read_tls(&mut self.input, &mut self.output)
                .handle_all(&mut self.plaintext)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
    }

    // Drain only bytes acknowledged by the transport, including on error.
    fn drain_output(&mut self) -> io::Result<usize> {
        let mut sent = 0;
        let result = loop {
            let Some(rest) = self.output.get(sent..) else {
                break Err(io::ErrorKind::InvalidData.into());
            };
            if rest.is_empty() {
                break Ok(sent);
            }
            match self.sock.write(rest) {
                Ok(0) => break Err(io::ErrorKind::WriteZero.into()),
                Ok(n) if n <= rest.len() => sent += n,
                Ok(_) => break Err(io::ErrorKind::InvalidData.into()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(err),
            }
        };
        self.output.drain(..sent);
        result
    }
}

impl<S: SideData, T: Read + Write> Read for Stream<S, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.plaintext.is_empty()
            && !self
                .conn
                .common
                .recv
                .has_received_close_notify
        {
            self.complete_io()?;
        }
        let len = buf.len().min(self.plaintext.len());
        buf[..len].copy_from_slice(&self.plaintext[..len]);
        self.plaintext.drain(..len);
        Ok(len)
    }
}

impl<S: SideData, T: Read + Write> Write for Stream<S, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.drain_output()?;
        let len = buf.len().min(16384);
        if len > 0 {
            self.conn
                .write((&buf[..len]).into(), &mut self.output)
                .map_err(io::Error::other)?;
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain_output()?;
        self.sock.flush()
    }
}
