//! PHP `DriversTest` scenarios through the framework's HTTP and cache fakes.

use laravel::{Application, http::client, time::ToSpan};
use spatie_suspicious_login::{
    Error,
    drivers::{Geolocation, LocationDriver, Reputation, ReputationDriver, ReputationSource},
};

use std::error::Error as _;
fn application() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .create()
}

#[laravel::test(app = application)]
async fn ipinfo_uses_native_http_and_cache_with_expiry(app: Application) -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "ipinfo.io/*",
            serde_json::json!({"country":"be","city":"Antwerp","loc":"51.2194,4.4025"}),
        )
        .prevent_stray_requests();
    let driver = Geolocation {
        driver: LocationDriver::Ipinfo(Some("test-token".into())),
        cache_ttl: 60,
    };
    for _ in 0..2 {
        let location = driver
            .locate("81.82.83.84".parse().unwrap(), None)
            .await?
            .unwrap();
        assert_eq!(location.country, "BE");
        assert_eq!(location.city.as_deref(), Some("Antwerp"));
        assert_eq!(
            (location.latitude, location.longitude),
            (Some(51.2194), Some(4.4025))
        );
    }
    http.assert_sent_count(1)
        .assert_sent(|request| request.header("authorization") == Some("Bearer test-token"));
    app.travel(61.seconds());
    driver.locate("81.82.83.84".parse().unwrap(), None).await?;
    http.assert_sent_count(2);
    assert!(!format!("{driver:?}").contains("test-token"));
    Ok(())
}

#[laravel::test(app = application)]
async fn reserved_addresses_never_leave_the_application() -> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let reputation = ReputationDriver {
        source: ReputationSource::AbuseIpDb("test-secret".into()),
        ..Default::default()
    };
    for address in [
        "192.168.1.10",
        "127.0.0.1",
        "10.0.0.1",
        "169.254.2.3",
        "100.64.0.1",
        "192.0.2.1",
        "198.18.0.1",
        "0.1.2.3",
        "240.0.0.1",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "2001:db8::1",
        "2001:2::1",
        "2002:c0a8:101::1",
        "3fff::1",
        "::ffff:127.0.0.1",
    ] {
        let ip = address.parse().unwrap();
        assert!(
            Geolocation::default().locate(ip, None).await?.is_none(),
            "{address}"
        );
        assert_eq!(
            reputation.check(ip).await?,
            Reputation::default(),
            "{address}"
        );
    }
    http.assert_nothing_sent();
    Ok(())
}

#[laravel::test(app = application)]
async fn maxmind_reuses_validated_and_lazily_loaded_databases_across_uncached_ips()
-> laravel::Result<()> {
    for validate_first in [true, false] {
        let file = tempfile::NamedTempFile::new()?;
        let bytes = include_bytes!("fixtures/GeoIP2-City-Test.mmdb");
        std::fs::write(file.path(), bytes)?;
        let modified = file.as_file().metadata()?.modified()?;
        let driver = Geolocation {
            driver: LocationDriver::MaxMind(file.path().to_owned()),
            ..Default::default()
        };
        if validate_first {
            driver.validate()?;
        } else {
            assert_eq!(
                driver
                    .locate("89.160.20.128".parse()?, None)
                    .await?
                    .unwrap()
                    .country,
                "SE"
            );
        }

        // Keep the file's identity unchanged so only a redundant read sees corrupt bytes.
        std::fs::write(file.path(), vec![0; bytes.len()])?;
        file.as_file().set_modified(modified)?;
        let cloned = driver.clone();
        let independent = Geolocation {
            driver: LocationDriver::MaxMind(file.path().to_owned()),
            cache_ttl: 60,
        };
        let (sweden, japan) = laravel::task::try_join!(
            cloned.locate("89.160.20.129".parse()?, None),
            independent.locate("2001:218::".parse()?, None),
        )?;
        assert_eq!(sweden.unwrap().country, "SE");
        assert_eq!(japan.unwrap().country, "JP");
        laravel::cache::flush().await?;
    }
    Ok(())
}

#[laravel::test(app = application)]
async fn maxmind_reloads_changed_databases_and_retries_failed_loads() -> laravel::Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let bytes = include_bytes!("fixtures/GeoIP2-City-Test.mmdb");
    std::fs::write(file.path(), bytes)?;
    let modified = file.as_file().metadata()?.modified()?;
    let driver = Geolocation {
        driver: LocationDriver::MaxMind(file.path().to_owned()),
        ..Default::default()
    };
    driver.validate()?;

    let mut updated = bytes.to_vec();
    let city = "Linköping".as_bytes();
    let start = updated.windows(city.len()).position(|v| v == city).unwrap();
    updated[start..start + city.len()].copy_from_slice(b"New City!!");
    std::fs::write(file.path(), &updated)?;
    file.as_file()
        .set_modified(modified + std::time::Duration::from_secs(10))?;
    assert_eq!(
        driver
            .locate("89.160.20.128".parse()?, None)
            .await?
            .unwrap()
            .city
            .as_deref(),
        Some("New City!!")
    );

    std::fs::write(file.path(), b"invalid database")?;
    // A length change must invalidate the reader even when the modification time matches.
    file.as_file()
        .set_modified(modified + std::time::Duration::from_secs(10))?;
    assert!(matches!(
        driver.validate(),
        Err(Error::MaxMindDatabase { .. })
    ));
    assert!(driver.locate("89.160.20.129".parse()?, None).await.is_err());
    std::fs::write(file.path(), bytes)?;
    assert_eq!(
        driver
            .locate("89.160.20.129".parse()?, None)
            .await?
            .unwrap()
            .city
            .as_deref(),
        Some("Linköping")
    );
    Ok(())
}

#[laravel::test(app = application)]
async fn location_outages_produce_unknown_evidence() -> laravel::Result<()> {
    let http = client::fake()
        .with("ipinfo.io/81.82.83.84/*", client::response().status(429))
        .with("ipinfo.io/5.6.7.8/*", client::failed_connection())
        .with("ipinfo.io/9.8.7.6/*", serde_json::json!({"bogon":true}))
        .prevent_stray_requests();
    for address in ["81.82.83.84", "5.6.7.8", "9.8.7.6"] {
        assert!(
            Geolocation::default()
                .locate(address.parse().unwrap(), None)
                .await?
                .is_none()
        );
    }
    http.assert_sent_count(3);
    Ok(())
}

#[laravel::test(app = application)]
async fn tor_and_abuseipdb_return_cached_reputation() -> laravel::Result<()> {
    let http = client::fake()
        .with(
            "https://example.test/tor",
            client::response().body("# list\n81.82.83.84\n2001:4860:4860::8888\n"),
        )
        .with(
            "api.abuseipdb.com/*",
            serde_json::json!({"data":{"isTor":false,"abuseConfidenceScore":73}}),
        )
        .prevent_stray_requests();
    let tor = ReputationDriver {
        source: ReputationSource::Tor("https://example.test/tor".into()),
        ..Default::default()
    };
    assert!(tor.check("81.82.83.84".parse().unwrap()).await?.tor);
    assert!(!tor.check("5.6.7.8".parse().unwrap()).await?.tor);
    let abuse = ReputationDriver {
        source: ReputationSource::AbuseIpDb("test-key".into()),
        ..Default::default()
    };
    for _ in 0..2 {
        assert_eq!(
            abuse.check("9.8.7.6".parse().unwrap()).await?.abuse_score,
            Some(73)
        );
    }
    http.assert_sent_count(2).assert_sent(|request| {
        request.header("key") == Some("test-key") && request.url().contains("ipAddress=9.8.7.6")
    });
    assert!(!format!("{abuse:?}").contains("test-key"));
    Ok(())
}

#[laravel::test]
fn invalid_drivers_fail_with_actionable_configuration_errors() {
    let geolocation = Geolocation {
        driver: LocationDriver::Unknown("missing".into()),
        ..Default::default()
    };
    assert!(
        matches!(geolocation.validate(), Err(Error::UnknownLocationDriver(name)) if name == "missing")
    );
    let reputation = ReputationDriver {
        source: ReputationSource::Unknown("missing".into()),
        ..Default::default()
    };
    assert!(
        matches!(reputation.validate(), Err(Error::UnknownReputationSource(name)) if name == "missing")
    );
    let reputation = ReputationDriver {
        source: ReputationSource::AbuseIpDb(String::new()),
        ..Default::default()
    };
    assert!(matches!(
        reputation.validate(),
        Err(Error::MissingAbuseIpDbKey)
    ));
}

#[laravel::test]
fn missing_maxmind_database_preserves_the_path_and_original_error() {
    let path = std::path::PathBuf::from("/does/not/exist.mmdb");
    let geolocation = Geolocation {
        driver: LocationDriver::MaxMind(path.clone()),
        ..Default::default()
    };
    let error = geolocation.validate().unwrap_err();
    assert!(matches!(&error, Error::MaxMindDatabase { path: actual, .. } if *actual == path));
    assert!(error.source().unwrap().is::<maxminddb::MaxMindDbError>());
    assert!(error.to_string().contains("exist.mmdb"));
}

#[laravel::test(app = application)]
async fn disabled_drivers_ignore_previously_cached_evidence() -> laravel::Result<()> {
    let http = client::fake()
        .with("ipinfo.io/*", serde_json::json!({"country": "BE"}))
        .with(
            "api.abuseipdb.com/*",
            serde_json::json!({"data": {"isTor": true, "abuseConfidenceScore": 90}}),
        )
        .prevent_stray_requests();
    let ip = "81.82.83.84".parse().unwrap();
    assert!(Geolocation::default().locate(ip, None).await?.is_some());
    let reputation = ReputationDriver {
        source: ReputationSource::AbuseIpDb("test-key".into()),
        ..Default::default()
    };
    assert!(reputation.check(ip).await?.tor);

    assert_eq!(Geolocation::disabled().locate(ip, None).await?, None);
    assert_eq!(
        ReputationDriver::default().check(ip).await?,
        Reputation::default()
    );
    http.assert_sent_count(2);
    Ok(())
}

#[laravel::test(app = application)]
async fn maxmind_decodes_known_coordinates_and_returns_none_for_missing_addresses()
-> laravel::Result<()> {
    let http = client::fake().prevent_stray_requests();
    let driver = Geolocation {
        driver: LocationDriver::MaxMind(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/GeoIP2-City-Test.mmdb"),
        ),
        ..Default::default()
    };
    driver.validate()?;
    let location = driver
        .locate("89.160.20.128".parse().unwrap(), None)
        .await?
        .unwrap();
    assert_eq!(location.country, "SE");
    assert_eq!(location.city.as_deref(), Some("Linköping"));
    assert_eq!(
        (location.latitude, location.longitude),
        (Some(58.4167), Some(15.6167))
    );
    assert!(
        driver
            .locate("81.82.83.84".parse().unwrap(), None)
            .await?
            .is_none()
    );
    let ipv6 = driver
        .locate("2001:218::".parse().unwrap(), None)
        .await?
        .unwrap();
    assert_eq!(ipv6.country, "JP");
    assert_eq!(ipv6.city, None);
    assert!(
        driver
            .locate("2c0f:ff00::1".parse().unwrap(), None)
            .await?
            .is_none()
    );
    http.assert_nothing_sent();
    Ok(())
}
