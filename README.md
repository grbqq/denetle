# denetle

**Sunucu güvenlik denetimi — 13 kontrol, tek komut, tek rapor.**

Sunucunuzu, sitenizi ve log'larınızı tek geçişte denetler; bulguları tek bir
risk skoruna (0–100, A–F) indirger ve her bulgu için **ne yapılacağını** yazar.

```
denetle ./                        # dizin + sistem denetimi
denetle --web https://site.com    # web başlıkları + TLS sertifikası
denetle --report rapor.html       # HTML rapor
```

## Neden tek komut?

Ayrı araçlar ayrı raporlar üretir; kime önce bakacağını bilemezsin. `denetle`
hepsini **tek normatif bulgu modeline** çevirir:

| Alan | Anlam |
|---|---|
| önem | critical / high / medium / low |
| modül | hangi kontrol buldu |
| açıklama | nedir, neden risklidir |
| düzeltme | tam komut/başlık — kopyala-uygula |

## 13 modül

| Modül | Ne denetler | Girdi |
|---|---|---|
| `envguard` | `.env`/yapılandırmada sır sızıntısı (AWS, GitHub, Stripe, özel anahtar…) | dizin |
| `permlens` | SUID/SGID, dünya-yazılabilir, sahipsiz dosya | dizin |
| `sshaudit` | `sshd_config`: root girişi, parola auth, zayıf KEX/Cipher/MAC | dizin |
| `webhdr` | CSP, HSTS, X-Frame-Options, Referrer-Policy, sunucu sızıntısı | `--web` |
| `certwatch` | Sertifika süresi, alan adı kapsaması, SAN | `--web` |
| `iocscan` | Log'larda IOC (IP/hash/domain) — geçersiz IP'ler ayıklanır | `--ioc` |
| `hashaudit` | Baseline'a göre değişen/eklenen/silinen dosya | `--baseline` |
| `passpolicy` | `/etc/passwd`, `/etc/shadow`, `/etc/login.defs` | sistem |
| `dnsbudget` | DNS çözümleme süresi ve başarısı | ağ |
| `logmask` | Log'larda e-posta, TCKN, kredi kartı (Luhn), Bearer token | dizin |
| `yaraforge` | IOC'den YARA kuralı üretir ve **derleyiciyle doğrular** | `--ioc` |
| `logslice` | Log yapısı sağlığı: bozuk satır oranı, zaman alanı | dizin |
| `scancompare` | İki nmap çıktısı arasında açılan/kapanan port | `--nmap-*` |

## Kullanım

```bash
denetle --list                                   # modülleri göster
denetle . --only permlens,envguard               # seçili modüller
denetle . --skip dnsbudget                       # atlanacaklar
denetle . --report rapor.html --json rapor.json  # HTML + JSON çıktı

# CI kapısı: high ve üstü bulgu varsa çıkış kodu 1
denetle . --fail-on high --quiet
```

### Tam denetim örneği

```bash
denetle . \
  --web https://ornek.com \
  --ioc ioc.txt \
  --baseline baseline.json \
  --nmap-before once.txt --nmap-after sonra.txt \
  --report rapor.html
```

## Risk skoru

```
skor = 100 − Σ(önem ağırlığı)
critical 30 · high 15 · medium 6 · low 2 · info 0
```

| Skor | Not |
|---|---|
| 90+ | A |
| 80–89 | B |
| 70–79 | C |
| 60–69 | D |
| 40–59 | E |
| <40 | F |

## Gerçek çıktı örneği

Bu makinenin SSH yapılandırması:

```
  ✓ sshaudit   SSH sunucu yapılandırması — 5 bulgu, 0 ms
  ...
  ● [HIGH] Parola ile SSH girişi açık
      PasswordAuthentication açık. Parola tabanlı giriş,
      brute-force ve parola sızıntısına karşı savunmasızdır.
      Düzeltme: sshd_config: PasswordAuthentication no (önce
      anahtar kurulumu!)
```

`https://google.com` denetimi (gerçek bulgu):

```
  ● [LOW] CSP yalnızca raporlama modunda
      Content-Security-Policy-Report-Only gönderiliyor —
      tarayıcı ihlalleri ENGELLEMİYOR, sadece raporluyor.
```

## Kurulum

```bash
git clone https://github.com/grbqq/denetle.git
cd denetle
# isteğe bağlı, YARA doğrulaması için:
pip install yara-python
```

Python 3.9+. Zorunlu dış bağımlılık yok.

## Test

```bash
python -m pytest tests/ -q      # 27 test
```

## Lisans

MIT

## Gerçek kullanım notu

`denetle` kendi deposunu da denetler — bu da bir doğrulama testidir:

```bash
git clone https://github.com/grbqq/denetle.git && cd denetle
python -m denetle.cli .
```

İlk çalıştırmada `envguard` bu deponun **kendi test dosyasını** "özel anahtar"
olarak işaretledi (test içinde `-----BEGIN RSA PRIVATE KEY-----` metni vardı).
İki seçenek vardı: kuralı zayıflatmak veya test verisini düzeltmek.
**Test verisi düzeltildi** — kural değil, veri yanlıştı.

Bu, aracın kendi kendini denetleyen bir araç olduğunun kanıtıdır.
