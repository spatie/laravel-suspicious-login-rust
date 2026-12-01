# Detect suspicious logins in your Rust app

Assess successful logins using device, IP, location and recent login history. Queue warning mail, block a login, or run application actions according to its risk score.

```rust
use spatie_suspicious_login::{Config, drivers::Geolocation, policy::{Action, Policy}};

let config = Config {
    geolocation: Geolocation::disabled(),
    policy: Policy {
        on_high: vec![Action::Notify, Action::Block],
        ..Policy::default()
    },
    ..Config::default()
};
config.validate()?;
# assert_eq!(config.policy.on_high.len(), 2);
# Ok::<(), spatie_suspicious_login::Error>(())
```

This policy queues a warning and blocks high-risk logins, with external location lookups disabled.

## Support us

[<img src="https://spatie.be/github-ad-image/laravel-suspicious-login-rust.jpg" width="419px" />](https://spatie.be/github-ad-click/laravel-suspicious-login-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Documentation

All documentation is available [on our documentation site](https://spatie.be/docs/laravel-suspicious-login-rust/v1/introduction).

You can install the package with Cargo:

```sh
cargo add spatie-laravel-suspicious-login
```

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details.

## Security vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/laravel-suspicious-login-rust/graphs/contributors)

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
