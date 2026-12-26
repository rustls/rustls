//! The order of TLS 1.3 handshake messages.
//!
//! This module is translated to Lean and proved equal to the model of
//! RFC 9846 Appendix A in `rustls/lean/rfc9846.lean`.  To keep that
//! translation possible it depends on nothing but `core`, and uses only
//! plain enums, `bool` and `Option`.

/// The client states from RFC 9846 Appendix A.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Client {
    Start,
    Retry {
        offered_psk: bool,
    },
    WaitSh {
        retried: bool,
        psk: bool,
        early: bool,
    },
    WaitEe {
        psk: bool,
        early: bool,
    },
    WaitCertCr,
    WaitCert,
    WaitCv {
        creq: bool,
    },
    WaitFinished {
        early: bool,
        creq: bool,
    },
    SendEoed,
    SendCert,
    SendCv,
    SendFinished,
    Connected,
}

impl Client {
    /// Returns the state after `m`, or `None` if `m` is not legal in this state.
    pub(crate) fn step(self, m: Msg) -> Option<Self> {
        match (self, m) {
            (Self::Start, Msg::ClientHello { psk, early }) => match !early || psk {
                true => Some(Self::WaitSh {
                    retried: false,
                    psk,
                    early,
                }),
                false => None,
            },
            (
                Self::WaitSh {
                    retried: false,
                    psk,
                    ..
                },
                Msg::HelloRetryRequest,
            ) => Some(Self::Retry { offered_psk: psk }),
            (Self::Retry { offered_psk }, Msg::ClientHello { psk, early: false }) => {
                match !psk || offered_psk {
                    true => Some(Self::WaitSh {
                        retried: true,
                        psk,
                        early: false,
                    }),
                    false => None,
                }
            }
            (
                Self::WaitSh {
                    psk: offered,
                    early,
                    ..
                },
                Msg::ServerHello { psk },
            ) => match !psk || offered {
                true => Some(Self::WaitEe {
                    psk,
                    early: psk && early,
                }),
                false => None,
            },
            (Self::WaitEe { psk, early }, Msg::EncryptedExtensions { early: accept }) => {
                match !accept || early {
                    true => Some(match psk {
                        true => Self::WaitFinished {
                            early: accept,
                            creq: false,
                        },
                        false => Self::WaitCertCr,
                    }),
                    false => None,
                }
            }
            (Self::WaitCertCr, Msg::CertificateRequest) => Some(Self::WaitCert),
            (Self::WaitCertCr, Msg::Certificate { empty: false }) => {
                Some(Self::WaitCv { creq: false })
            }
            (Self::WaitCert, Msg::Certificate { empty: false }) => {
                Some(Self::WaitCv { creq: true })
            }
            (Self::WaitCv { creq }, Msg::CertificateVerify) => {
                Some(Self::WaitFinished { early: false, creq })
            }
            (Self::WaitFinished { early, creq }, Msg::Finished) => Some(match (early, creq) {
                (true, _) => Self::SendEoed,
                (false, true) => Self::SendCert,
                (false, false) => Self::SendFinished,
            }),
            (Self::SendEoed, Msg::EndOfEarlyData) => Some(Self::SendFinished),
            (Self::SendCert, Msg::Certificate { empty }) => Some(match empty {
                true => Self::SendFinished,
                false => Self::SendCv,
            }),
            (Self::SendCv, Msg::CertificateVerify) => Some(Self::SendFinished),
            (Self::SendFinished, Msg::Finished) => Some(Self::Connected),
            _ => None,
        }
    }
}

/// The server states from RFC 9846 Appendix A.2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Server {
    Start,
    Retry {
        offered_psk: bool,
    },
    SendSh {
        retried: bool,
        psk: bool,
        early: bool,
    },
    SendEe {
        psk: bool,
        early: bool,
    },
    SendCertCr,
    SendCert,
    SendCv {
        creq: bool,
    },
    SendFinished {
        early: bool,
        creq: bool,
    },
    WaitEoed,
    WaitCert,
    WaitCv,
    WaitFinished,
    Connected,
}

impl Server {
    /// Returns the state after `m`, or `None` if `m` is not legal in this state.
    pub(crate) fn step(self, m: Msg) -> Option<Self> {
        match (self, m) {
            (Self::Start, Msg::ClientHello { psk, early }) => match !early || psk {
                true => Some(Self::SendSh {
                    retried: false,
                    psk,
                    early,
                }),
                false => None,
            },
            (
                Self::SendSh {
                    retried: false,
                    psk,
                    ..
                },
                Msg::HelloRetryRequest,
            ) => Some(Self::Retry { offered_psk: psk }),
            (Self::Retry { offered_psk }, Msg::ClientHello { psk, early: false }) => {
                match !psk || offered_psk {
                    true => Some(Self::SendSh {
                        retried: true,
                        psk,
                        early: false,
                    }),
                    false => None,
                }
            }
            (
                Self::SendSh {
                    psk: offered,
                    early,
                    ..
                },
                Msg::ServerHello { psk },
            ) => match !psk || offered {
                true => Some(Self::SendEe {
                    psk,
                    early: psk && early,
                }),
                false => None,
            },
            (Self::SendEe { psk, early }, Msg::EncryptedExtensions { early: accept }) => {
                match !accept || early {
                    true => Some(match psk {
                        true => Self::SendFinished {
                            early: accept,
                            creq: false,
                        },
                        false => Self::SendCertCr,
                    }),
                    false => None,
                }
            }
            (Self::SendCertCr, Msg::CertificateRequest) => Some(Self::SendCert),
            (Self::SendCertCr, Msg::Certificate { empty: false }) => {
                Some(Self::SendCv { creq: false })
            }
            (Self::SendCert, Msg::Certificate { empty: false }) => {
                Some(Self::SendCv { creq: true })
            }
            (Self::SendCv { creq }, Msg::CertificateVerify) => {
                Some(Self::SendFinished { early: false, creq })
            }
            (Self::SendFinished { early, creq }, Msg::Finished) => Some(match (early, creq) {
                (true, _) => Self::WaitEoed,
                (false, true) => Self::WaitCert,
                (false, false) => Self::WaitFinished,
            }),
            (Self::WaitEoed, Msg::EndOfEarlyData) => Some(Self::WaitFinished),
            (Self::WaitCert, Msg::Certificate { empty }) => Some(match empty {
                true => Self::WaitFinished,
                false => Self::WaitCv,
            }),
            (Self::WaitCv, Msg::CertificateVerify) => Some(Self::WaitFinished),
            (Self::WaitFinished, Msg::Finished) => Some(Self::Connected),
            _ => None,
        }
    }
}

/// A handshake message, reduced to the content that affects message order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Msg {
    ClientHello {
        /// The client offers the `pre_shared_key` extension.
        psk: bool,
        /// The client offers the `early_data` extension.
        early: bool,
    },
    HelloRetryRequest,
    ServerHello {
        /// The server selects one of the offered PSKs.
        psk: bool,
    },
    EncryptedExtensions {
        /// The server accepts early data.
        early: bool,
    },
    CertificateRequest,
    Certificate {
        /// The `certificate_list` field has length zero.
        empty: bool,
    },
    CertificateVerify,
    Finished,
    EndOfEarlyData,
}
