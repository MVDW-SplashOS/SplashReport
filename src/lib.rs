//! SplashOS problem reporting. See [`report`] for what is collected, how
//! it is redacted and where it goes; `splash-report` is the command line
//! (src/bin/splash-report.rs). [`app`] is for programs packaged on their
//! own, outside SplashOS.
pub mod app;
pub mod kv;
pub mod report;
pub mod sys;
