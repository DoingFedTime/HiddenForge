# 2.x reference

`entrypoint.py`, `healthcheck.py` and `vanity.py` are the 2.x Python runtime.
3.0 replaced them with the Rust binary in `hiddenforge-rs/`, and the image does
not contain them. They stay here as the reference the differential tests hold
the Rust runtime to (`tests/rust/`).
