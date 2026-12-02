from argus_leaks.main import PATTERNS, shannon_entropy


def test_aws_access_key_yakalaniyor():
    metin = "AKIA" + "A" * 16
    assert PATTERNS["AWS Access Key"].search(metin) is not None


def test_aws_secret_key_yakalaniyor():
    metin = 'aws_secret_access_key = "' + "A" * 40 + '"'
    assert PATTERNS["AWS Secret Key (olası)"].search(metin) is not None


def test_google_api_key_yakalaniyor():
    metin = "AIza" + "A" * 35
    assert PATTERNS["Google API Key"].search(metin) is not None


def test_digitalocean_token_yakalaniyor():
    metin = "dop_v1_" + "0" * 64
    assert PATTERNS["DigitalOcean Personal Access Token"].search(metin) is not None


def test_hashicorp_vault_token_yakalaniyor():
    metin = "hvs." + "A" * 24
    assert PATTERNS["HashiCorp Vault Token"].search(metin) is not None


def test_github_pat_yakalaniyor():
    metin = "ghp_" + "A" * 36
    assert PATTERNS["GitHub Personal Access Token"].search(metin) is not None


def test_github_fine_grained_yakalaniyor():
    metin = "github_pat_" + "A" * 22
    assert PATTERNS["GitHub Fine-Grained Token"].search(metin) is not None


def test_npm_token_yakalaniyor():
    metin = "npm_" + "A" * 36
    assert PATTERNS["npm Token"].search(metin) is not None


def test_pypi_token_yakalaniyor():
    metin = "pypi-AgEIcHlwaS5vcmc" + "A" * 50
    assert PATTERNS["PyPI Token"].search(metin) is not None


def test_rubygems_key_yakalaniyor():
    metin = "rubygems_" + "0" * 48
    assert PATTERNS["RubyGems API Key"].search(metin) is not None


def test_dockerhub_token_yakalaniyor():
    metin = "dckr_pat_" + "A" * 27
    assert PATTERNS["Docker Hub Personal Access Token"].search(metin) is not None


def test_slack_token_yakalaniyor():
    metin = "xoxb-" + "A" * 10
    assert PATTERNS["Slack Token"].search(metin) is not None


def test_slack_webhook_yakalaniyor():
    metin = "https://hooks.slack.com/services/" + "A" * 20
    assert PATTERNS["Slack Webhook URL"].search(metin) is not None


def test_twilio_sid_yakalaniyor():
    metin = "AC" + "0" * 32
    assert PATTERNS["Twilio Account SID"].search(metin) is not None


def test_sendgrid_key_yakalaniyor():
    metin = "SG." + "A" * 22 + "." + "A" * 43
    assert PATTERNS["SendGrid API Key"].search(metin) is not None


def test_mailgun_key_yakalaniyor():
    metin = "key-" + "0" * 32
    assert PATTERNS["Mailgun API Key"].search(metin) is not None


def test_discord_bot_token_yakalaniyor():
    metin = "M" + "A" * 23 + "." + "A" * 6 + "." + "A" * 27
    assert PATTERNS["Discord Bot Token"].search(metin) is not None


def test_stripe_key_yakalaniyor():
    metin = "sk_live_" + "A" * 24
    assert PATTERNS["Stripe Secret Key"].search(metin) is not None


def test_square_access_token_yakalaniyor():
    metin = "sq0atp-" + "A" * 22
    assert PATTERNS["Square Access Token"].search(metin) is not None


def test_square_oauth_secret_yakalaniyor():
    metin = "sq0csp-" + "A" * 43
    assert PATTERNS["Square OAuth Secret"].search(metin) is not None


def test_facebook_token_yakalaniyor():
    metin = "EAACEdEose0cBA" + "A" * 20
    assert PATTERNS["Facebook Access Token"].search(metin) is not None


def test_shopify_access_token_yakalaniyor():
    metin = "shpat_" + "A" * 32
    assert PATTERNS["Shopify Access Token"].search(metin) is not None


def test_shopify_custom_token_yakalaniyor():
    metin = "shpca_" + "A" * 32
    assert PATTERNS["Shopify Custom App Token"].search(metin) is not None


def test_okta_token_yakalaniyor():
    metin = "00" + "A" * 40
    assert PATTERNS["Okta API Token"].search(metin) is not None


def test_newrelic_key_yakalaniyor():
    metin = "NRAK-" + "A" * 27
    assert PATTERNS["New Relic API Key"].search(metin) is not None


def test_notion_token_yakalaniyor():
    metin = "secret_" + "A" * 43
    assert PATTERNS["Notion Integration Token"].search(metin) is not None


def test_openai_key_yakalaniyor():
    metin = "sk-" + "A" * 20
    assert PATTERNS["OpenAI API Key"].search(metin) is not None


def test_postman_key_yakalaniyor():
    metin = "PMAK-" + "0" * 24 + "-" + "0" * 34
    assert PATTERNS["Postman API Key"].search(metin) is not None


def test_sentry_token_yakalaniyor():
    metin = "sntrys_" + "A" * 40
    assert PATTERNS["Sentry Auth Token"].search(metin) is not None


def test_linear_key_yakalaniyor():
    metin = "lin_api_" + "A" * 40
    assert PATTERNS["Linear API Key"].search(metin) is not None


def test_jwt_yakalaniyor():
    metin = "eyJ" + "A" * 10 + ".eyJ" + "A" * 10 + "." + "A" * 10
    assert PATTERNS["JWT Token"].search(metin) is not None


def test_private_key_yakalaniyor():
    metin = "-----BEGIN RSA PRIVATE KEY-----"
    assert PATTERNS["Özel Anahtar Dosyası (Private Key)"].search(metin) is not None


def test_veritabani_baglantisi_yakalaniyor():
    metin = "postgres://kullanici:sifre123@localhost:5432/db"
    assert PATTERNS["Veritabanı Bağlantı Adresi"].search(metin) is not None


def test_datadog_key_yakalaniyor():
    metin = 'dd_api_key = "' + "0" * 32 + '"'
    assert PATTERNS["Datadog API Key"].search(metin) is not None


def test_algolia_key_yakalaniyor():
    metin = 'algolia_admin_key = "' + "0" * 32 + '"'
    assert PATTERNS["Algolia Admin API Key"].search(metin) is not None


def test_genel_sifre_atamasi_yakalaniyor():
    metin = 'password = "cokGizliSifre123"'
    assert PATTERNS["Genel şifre/anahtar ataması"].search(metin) is not None


def test_temiz_metinde_hicbir_sey_yakalanmiyor():
    """
    Hiçbir kalıbın, tamamen zararsız bir metinde yanlışlıkla
    eşleşmemesi gerekiyor. Tüm kalıpları tek tek, aynı anda kontrol
    ediyoruz.
    """
    metin = "bu tamamen zararsız, sıradan bir metin, içinde hiçbir sızıntı yok"
    for isim, desen in PATTERNS.items():
        assert desen.search(metin) is None, f"{isim} kalıbı, zararsız metinde yanlışlıkla eşleşti"


def test_entropi_rastgele_metinde_yuksek():
    rastgele_metin = "q7Xk9mP2zVl8nQ4wRtYj3bHc5sMx"
    assert shannon_entropy(rastgele_metin) >= 4.0


def test_entropi_normal_cumlede_dusuk():
    normal_metin = "bu normal bir cumle ve hic rastgele degil"
    assert shannon_entropy(normal_metin) < 4.0