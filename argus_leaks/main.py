import click
import tempfile
import shutil
import re
import os
import atexit
from git import Repo
from rich.console import Console
from rich.table import Table

console = Console()

# 5 MB'tan büyük dosyaları atlıyoruz — gerçek kod/config dosyaları
# neredeyse hiçbir zaman bu kadar büyük olmaz, büyük olanlar genelde
# resim/video/binary dosyalardır ve taramamıza gerek yoktur.
MAKS_DOSYA_BOYUTU = 5 * 1024 * 1024  # 5 MB, bayt cinsinden

# Her kalıp, belirli bir servisin veya genel bir sızıntı türünün
# bilinen, sektörde kabul görmüş yazım formatına göre oluşturuldu.
PATTERNS = {
    # --- Bulut servisleri ---
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "AWS Secret Key (olası)": re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),

    # --- Kod barındırma / paket servisleri ---
    "GitHub Personal Access Token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36}"),
    "GitHub Fine-Grained Token": re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    "npm Token": re.compile(r"npm_[A-Za-z0-9]{36}"),
    "PyPI Token": re.compile(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}"),

    # --- İletişim / mesajlaşma servisleri ---
    "Slack Token": re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
    "Slack Webhook URL": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
    "Twilio Account SID": re.compile(r"AC[a-f0-9]{32}"),
    "SendGrid API Key": re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    "Mailgun API Key": re.compile(r"key-[a-f0-9]{32}"),

    # --- Ödeme servisleri ---
    "Stripe Secret Key": re.compile(r"sk_(live|test)_[A-Za-z0-9]{24,}"),

    # --- Kimlik doğrulama / genel token türleri ---
    "JWT Token": re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "Özel Anahtar Dosyası (Private Key)": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),

    # --- Veritabanı bağlantı adresleri (içinde kullanıcı adı + şifre geçen) ---
    "Veritabanı Bağlantı Adresi": re.compile(r"(?i)(postgres|postgresql|mysql|mongodb(\+srv)?)://[^:\s]+:[^@\s]+@"),

    # --- Genel, servise özel olmayan kalıp ---
    "Genel şifre/anahtar ataması": re.compile(r"(?i)(api_key|secret|password|token)\s*=\s*['\"][^'\"]{6,}['\"]"),
}


def guvenli_temizle(klasor_yolu):
    """
    Geçici klasörü siler. Zaten silinmişse (örneğin önceki bir
    temizlik sırasında) hata vermeden sessizce devam eder.
    """
    if os.path.exists(klasor_yolu):
        shutil.rmtree(klasor_yolu, ignore_errors=True)


def guncel_halde_var_mi(repo, dosya_yolu, desen):
    try:
        son_commit = repo.head.commit
        icerik = son_commit.tree[dosya_yolu].data_stream.read().decode("utf-8", errors="ignore")
        return bool(desen.search(icerik))
    except KeyError:
        return False
    except Exception:
        return False


def sizinti_ara(repo_path):
    repo = Repo(repo_path)
    commits = list(repo.iter_commits())
    console.print(f"Toplam [bold]{len(commits)}[/bold] commit taranıyor...\n")

    bulunan_sizintilar = []
    gorulen = set()
    atlanan_buyuk_dosya_sayisi = 0

    for commit in commits:
        for item in commit.tree.traverse():
            if item.type != "blob":
                continue

            # Büyük dosyaları atlıyoruz — hem hız hem güvenlik için.
            if item.size > MAKS_DOSYA_BOYUTU:
                atlanan_buyuk_dosya_sayisi += 1
                continue

            try:
                content = item.data_stream.read().decode("utf-8", errors="ignore")
            except Exception:
                continue

            for isim, desen in PATTERNS.items():
                if desen.search(content):
                    anahtar = (item.path, isim)
                    if anahtar in gorulen:
                        continue
                    gorulen.add(anahtar)

                    hala_aktif = guncel_halde_var_mi(repo, item.path, desen)

                    bulunan_sizintilar.append({
                        "commit": commit.hexsha[:7],
                        "tarih": commit.committed_datetime.strftime("%Y-%m-%d"),
                        "dosya": item.path,
                        "tur": isim,
                        "aktif": hala_aktif,
                    })

    if bulunan_sizintilar:
        console.print(f"\n[bold red]{len(bulunan_sizintilar)} olası sızıntı bulundu:[/bold red]\n")

        tablo = Table(show_lines=True)
        tablo.add_column("Tarih", style="cyan")
        tablo.add_column("Commit", style="magenta")
        tablo.add_column("Dosya", style="white")
        tablo.add_column("Tür", style="bold")
        tablo.add_column("Durum")

        for s in bulunan_sizintilar:
            if s["aktif"]:
                durum = "[bold red]HÂLÂ AKTİF[/bold red]"
            else:
                durum = "[yellow]Geçmişte Kaldı[/yellow]"
            tablo.add_row(s["tarih"], s["commit"], s["dosya"], s["tur"], durum)

        console.print(tablo)

        aktif_sayisi = sum(1 for s in bulunan_sizintilar if s["aktif"])
        if aktif_sayisi > 0:
            console.print(f"\n[bold red]Dikkat:[/bold red] {aktif_sayisi} sızıntı hâlâ güncel kodda duruyor. Bunları hemen iptal etmeni/değiştirmeni öneririm.")
    else:
        console.print("[bold green]Hiçbir sızıntı bulunamadı.[/bold green]")

    if atlanan_buyuk_dosya_sayisi > 0:
        console.print(f"[dim]{atlanan_buyuk_dosya_sayisi} büyük dosya (5 MB üzeri) taranmadan atlandı.[/dim]")


@click.command()
@click.argument("repo_url")
def main(repo_url):
    if repo_url.startswith("https://github.com/"):
        console.print(f"[bold green]Taranacak repo:[/bold green] {repo_url}")
        temp_dir = tempfile.mkdtemp()

        # atexit: program nasıl kapanırsa kapansın (normal bitiş, hata,
        # ya da kullanıcı Ctrl+C'ye bassa bile), bu fonksiyon mutlaka
        # çalışır ve geçici klasörü siler. finally'den daha güvenilir.
        atexit.register(guvenli_temizle, temp_dir)

        try:
            console.print("[yellow]Repo indiriliyor...[/yellow]")
            Repo.clone_from(repo_url, temp_dir)
            console.print("[bold green]İndirme tamamlandı.[/bold green]")
            sizinti_ara(temp_dir)

        except Exception as e:
            console.print(f"[bold red]Hata:[/bold red] Repo indirilemedi. {e}")

        finally:
            guvenli_temizle(temp_dir)
            console.print("\n[dim]Geçici dosyalar temizlendi.[/dim]")

    else:
        local_path = os.path.expanduser(repo_url)

        if not os.path.isdir(os.path.join(local_path, ".git")):
            console.print("[bold red]Hata:[/bold red] Bu ne geçerli bir GitHub linki ne de bir git reposu klasörü.")
            console.print("Örnek: [cyan]https://github.com/kullanici/repo[/cyan] ya da [cyan]/Users/sen/bir-repo[/cyan]")
            return

        console.print(f"[bold green]Taranacak yerel repo:[/bold green] {local_path}")
        sizinti_ara(local_path)


if __name__ == "__main__":
    main()