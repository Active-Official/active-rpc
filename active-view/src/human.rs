//! The human view: the formatter projection of the authored source.

use active_core::fmt::try_format;
use active_core::Module;

use crate::{ViewBytes, ViewError, ViewOptions};

pub(crate) fn render(module: &Module, options: &ViewOptions) -> Result<ViewBytes, ViewError> {
    let text = try_format(module, options.style).map_err(ViewError::Format)?;
    let bytes = text.into_bytes();
    let len = bytes.len() as u64;
    if len > options.max_view_bytes {
        return Err(ViewError::X008 {
            surface: "human",
            len,
            ceiling: options.max_view_bytes,
        });
    }
    Ok(ViewBytes {
        bytes,
        content_hash: None,
    })
}
