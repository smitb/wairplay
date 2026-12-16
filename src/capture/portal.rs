//! xdg-desktop-portal ScreenCast: ask the compositor for a monitor stream, or
//! for a new virtual monitor (to extend the desktop onto the receiver).
//! Restore tokens are saved so the share dialog only appears the first time.

use std::os::fd::OwnedFd;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use ashpd::desktop::{PersistMode, Session};
use ashpd::desktop::screencast::{CursorMode, Screencast, SelectSourcesOptions, SourceType};

pub struct ScreenCast {
    pub node_id: u32,
    /// The cursor comes as PipeWire metadata rather than drawn into the frames.
    pub cursor_metadata: bool,
    pub fd: OwnedFd,
    pub size: Option<(i32, i32)>,
    /// Keeps the portal session (and with it the stream) alive.
    proxy: Screencast,
    session: Session<Screencast>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Mirror an existing monitor.
    Monitor,
    /// A new virtual monitor that extends the desktop.
    Virtual,
}

fn token_path(source: Source) -> Result<PathBuf> {
    let d = dirs::config_dir().context("no config directory")?.join("wairplay");
    std::fs::create_dir_all(&d)?;
    Ok(d.join(match source {
        Source::Monitor => "screencast-restore-token",
        Source::Virtual => "screencast-restore-token-virtual",
    }))
}

pub async fn open(source: Source) -> Result<ScreenCast> {
    let proxy = Screencast::new().await.context("ScreenCast portal unavailable")?;
    if source == Source::Virtual && !proxy.available_source_types().await?.contains(SourceType::VIRTUAL) {
        anyhow::bail!("this desktop can't create virtual monitors (the screencast portal lacks the \"virtual\" source type)");
    }
    // GNOME doesn't draw the pointer into a virtual monitor's frames (nor send a
    // frame when only the pointer moves), so there we take the cursor as metadata
    // and draw it ourselves.
    let cursor_mode = if source == Source::Virtual
        && proxy.available_cursor_modes().await.is_ok_and(|m| m.contains(CursorMode::METADATA))
    {
        CursorMode::METADATA
    } else {
        CursorMode::EMBEDDED
    };
    tracing::debug!(
        "portal cursor modes {:?}; using {cursor_mode:?}",
        proxy.available_cursor_modes().await.ok()
    );
    let session = proxy.create_session(Default::default()).await?;
    let token = std::fs::read_to_string(token_path(source)?).ok();
    proxy
        .select_sources(
            &session,
            SelectSourcesOptions::default()
                .set_cursor_mode(cursor_mode)
                .set_sources(match source {
                    Source::Monitor => SourceType::MONITOR,
                    Source::Virtual => SourceType::VIRTUAL,
                })
                .set_multiple(false)
                .set_restore_token(token.as_deref().map(str::trim))
                .set_persist_mode(PersistMode::ExplicitlyRevoked),
        )
        .await?;
    let streams = proxy
        .start(&session, None, Default::default())
        .await?
        .response()
        .context("screen sharing was cancelled")?;
    if let Some(t) = streams.restore_token() {
        let _ = std::fs::write(token_path(source)?, t);
    }
    let stream = streams.streams().first().ok_or_else(|| anyhow!("portal returned no stream"))?.to_owned();
    let fd = proxy.open_pipe_wire_remote(&session, Default::default()).await?;
    Ok(ScreenCast {
        node_id: stream.pipe_wire_node_id(),
        cursor_metadata: cursor_mode == CursorMode::METADATA,
        size: stream.size(),
        fd,
        proxy,
        session,
    })
}

impl ScreenCast {
    /// End the share (GNOME removes its "sharing" indicator).
    pub async fn close(self) {
        if let Err(e) = self.session.close().await {
            tracing::debug!("closing screencast session: {e}");
        }
        drop(self.proxy);
    }
}
