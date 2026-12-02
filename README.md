# Argus

Yanlışlıkla bir API anahtarını veya şifreyi GitHub'a mı gönderdin? Argus, bunu bulur ve hâlâ risk altında olup olmadığını söyler.

Bir GitHub reposunun git geçmişini tarar; unutulmuş API anahtarı, şifre ve token gibi sızıntıları bulur, bunların hâlâ güncel kodda aktif mi yoksa geçmişte mi kaldığını gösterir.

Yanlış alarmları azaltmaya çalışır, ama hiçbir tarayıcı bunu tamamen garanti edemez.

Taranan repo yalnızca geçici olarak indirilir, işlem bitince bilgisayardan tamamen silinir.

## Kurulum

```
pip install argus-leaks
```

## Kullanım

```
argus-leaks https://github.com/kullanici/repo
```

Yerel bir klasörü taramak için:

```
argus-leaks /yerel/repo/yolu
```

---

# Argus (English)

Scans a GitHub repository's git history for leaked API keys, passwords, and tokens, and shows whether each one is still active in the current code or only remains in history.

It tries to reduce false alarms, but no scanner can guarantee this completely.

The scanned repo is only downloaded temporarily and is fully deleted once the scan finishes.

## Install

```
pip install argus-leaks
```

## Usage

```
argus-leaks https://github.com/user/repo
```

To scan a local folder instead:

```
argus-leaks /local/repo/path
```