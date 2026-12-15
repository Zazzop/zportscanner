# zportscanner

Saf Python ile yazılmış, tek dosyalık hızlı bir TCP port tarayıcı. Ek paket ya da kurulum gerekmez.

[English](README.md)

> **Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız sistemleri tarayın.** Başkasına ait sistemleri taramak yasal sorun doğurabilir ve çoğu sağlayıcının kullanım şartlarına aykırıdır. Bu, [zafiyet değerlendirmesi (`-A`)](#zafiyet-değerlendirmesi--a) ve `--poc` doğrulama parçacıklarını da kapsar: bunlar yalnızca yetkili güvenlik testi içindir ve ürettikleri her CVE, elle ve yetkili doğrulama gerektiren bir **adaydır**.

## Özellikler

- **Hızlı ve kaynak dostu**: Sınırlı bir iş parçacığı havuzu kullanır (varsayılan 200 bağlantı). 1–65535 arası tam tarama bile 65 bin iş parçacığı açmaz.
- **Esnek port listesi**: `80`, `1-1024`, `22,80,443`, `top` (yaklaşık 100 yaygın port), `all` ya da bunların karışımı.
- Açık portlar için **servis adı**, isteğe bağlı **banner okuma** (`-b`).
- **Zafiyet değerlendirmesi** (`-A`): açık servisleri parmak izler (ürün, sürüm, işletim sistemi ipucu) ve NVD'den bilinen CVE'leri listeler; isteğe bağlı salt-okunur doğrulama parçacığı (`--poc`).
- Sonuçları düz metin, JSON veya CSV olarak **dosyaya kaydetme**.
- **IPv4 ve IPv6** desteği (`-6`). Alan adı taramadan önce bir kez çözülür.
- Hatalı alan adı, hatalı port ve Ctrl+C durumlarında **anlaşılır hata mesajları**. Traceback çıkmaz.
- **Etkileşimli mod**: Argümansız çalıştırırsanız ilk sürümdeki gibi hedefi ve port aralığını sorar.

## Gereksinimler

Python 3.10 veya üstü. Windows, Linux ve macOS'ta çalışır.

## Hızlı başlangıç

```bash
git clone https://github.com/Zazzop/zportscanner.git
cd zportscanner
python zportscanner.py scanme.nmap.org -p top
```

`scanme.nmap.org`, Nmap projesinin tarayıcıları denemek için açtığı bir sunucudur. Lütfen bu sunucuyu yormayın.

## Kullanım

```text
python zportscanner.py HOST [-p SPEC] [-t SEC] [-w N] [-b] [-6]
                            [-A] [--no-vuln-lookup] [--poc] [--max-cves N]
                            [--min-cvss SCORE] [--nvd-api-key KEY]
                            [-o DOSYA] [-f BICIM] [-q]
```

| Seçenek | Açıklama | Varsayılan |
|---|---|---|
| `HOST` | Taranacak alan adı veya IP adresi | (zorunlu) |
| `-p`, `--ports SPEC` | Taranacak portlar: `80`, `1-1024`, `22,80,443`, `top`, `all` | `1-1024` |
| `-t`, `--timeout SEC` | Port başına bağlantı zaman aşımı (saniye) | `1.0` |
| `-w`, `--workers N` | Aynı anda açılacak bağlantı sayısı | `200` |
| `-b`, `--banner` | Servisin gönderdiği ilk satırı okur | kapalı |
| `-6`, `--ipv6` | IPv6 üzerinden çözer ve tarar | kapalı |
| `-o`, `--output DOSYA` | Sonuçları kaydeder; biçim uzantıdan anlaşılır (`.txt`, `.json`, `.csv`) | yok |
| `-f`, `--format` | Dosya biçimini zorlar: `txt`, `json` veya `csv` | uzantıdan |
| `-q`, `--quiet` | Yalnızca açık port numaralarını satır satır yazar | kapalı |
| `-V`, `--version` | Sürümü gösterir | |

**Zafiyet değerlendirmesi (yalnızca yetkili test):**

| Seçenek | Açıklama | Varsayılan |
|---|---|---|
| `-A`, `--assess` | Açık servisleri parmak izler ve bilinen CVE'leri sorgular (`-b` ima eder) | kapalı |
| `--no-vuln-lookup` | `-A` ile yalnızca parmak izi; CVE veritabanını sorgulamaz (çevrimdışı çalışır) | kapalı |
| `--poc` | `-A` ile her CVE için güvenli, salt-okunur doğrulama parçacığı ekler | kapalı |
| `--max-cves N` | Servis başına en çok CVE sayısı, CVSS'e göre sıralı | `8` |
| `--min-cvss SCORE` | Bu CVSS puanının altındaki CVE'leri yok sayar | `0` |
| `--nvd-api-key KEY` | Daha yüksek hız sınırı için NVD API anahtarı (ya da `NVD_API_KEY` ortam değişkeni) | yok |

### Örnekler

```bash
# Modemdeki yaygın portlar
python zportscanner.py 192.168.1.1 -p top

# Kendi bilgisayarınızdaki tüm portlar, hızlıca
python zportscanner.py 127.0.0.1 -p all -t 0.3 -w 1000

# Birkaç port, banner ile, JSON olarak kaydet
python zportscanner.py sunucum.local -p 21,22,25,80,443 -b -o sonuc.json

# Yalnızca port numaraları (başka araçlara aktarmak için)
python zportscanner.py 10.0.0.5 -p 1-10000 -q > acik.txt

# Etkileşimli mod (ilk sürümdeki gibi open_ports.txt dosyasına yazar)
python zportscanner.py
```

### Örnek çıktı

```text
$ python zportscanner.py 127.0.0.1 -p 1-2000
Scanning 127.0.0.1: 2000 port(s), 200 workers, 1.0s timeout
  135/tcp  open  epmap
  445/tcp  open  microsoft-ds
  912/tcp  open  vmware-authd
  902/tcp  open  vmware-auth
Done in 10.19s: 4 open of 2000 scanned.
```

Açık portlar bulundukları anda ekrana yazılır, bu yüzden ekrandaki sıra değişebilir. Dosyalar her zaman port numarasına göre sıralıdır.

### Çıktı biçimleri

- **txt**: Her satırda bir port numarası (ilk sürümdeki `open_ports.txt` ile aynı).
- **json**: Hedef, IP, tarama zamanı, taranan port sayısı, süre ve her açık port. `-A` ile her port ayrıca `product`, `version`, `os_hint`, `cpe` ve bir `vulns` listesi taşır (her biri: `cve`, `cvss`, `severity`, `confidence`, `description`, `references`, `url`; `--poc` ile ek olarak `verification`).
- **csv**: `host,ip,port,service,product,version,os,max_cvss,cves,banner` sütunları. Excel'de doğrudan açılır. (`-A` kullanılmadığında değerlendirme sütunları boş kalır.)

## Zafiyet değerlendirmesi (-A)

> **Yalnızca yetkili güvenlik testi için.** Değerlendirme, hedefe bağlanır ve ürün/sürüm bilgisini NVD'ye gönderir. Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız sistemlerde kullanın.

`-A` açıldığında zportscanner, bulunan her açık port için iki adım yapar:

1. **Parmak izi.** Banner'ı okur; banner yetmezse salt-okunur problar dener (HTTP için `HEAD /`, TLS portları için yalnızca el sıkışması). Buradan ürün, sürüm ve bir işletim sistemi ipucu çıkarır. `--no-vuln-lookup` ile bu adımda durur ve internete hiç çıkmaz.
2. **CVE araması.** Tespit edilen ürün/sürümü [NVD 2.0 API](https://nvd.nist.gov/developers/vulnerabilities) üzerinde arar ve bilinen CVE'leri CVSS puanına göre sıralı listeler.

### Aday CVE'ler ve güven etiketi

Dönen her CVE bir **adaydır**; kesin değildir. NVD'nin CPE sürüm aralıkları geniştir, bu yüzden her sonuç elle ve yetkili doğrulama ister. zportscanner sonuçları iki güven düzeyiyle etiketler:

- **`in-range`**: Tespit edilen sürüm, NVD'nin bu CVE için savunmasız olarak listelediği aralığın içinde. Bu sonuçlar listenin başında gösterilir.
- **`version?` (sürüm doğrulanmamış)**: NVD ürünü eşliyor ama sürüm doğrulanamadı (ör. yapılandırma yalnızca joker sürüm içeriyor ya da banner'dan sürüm çıkmadı). Bunları elle inceleyin.

### Güvenli doğrulama (`--poc`)

`--poc`, her CVE için küçük bir doğrulama parçacığı ekler. Bu parçacıklar **salt-okunurdur**: canlı banner/sürümü yeniden okuyup eşleşmeyi doğrularlar. Hiçbir şeyi istismar etmez, hedefe yük göndermez ve yıkıcı değildirler. Yalnızca "bu sürüm hâlâ açıkta mı?" sorusunu, yani *maruziyeti* kanıtlarlar. Bir açığın gerçekten istismar edilebilir olduğunu doğrulamak **ayrı, elle ve yetkili** bir test gerektirir.

### Gizlilik ve hız sınırı

- Değerlendirme internet gerektirir. NVD'ye yalnızca **ürün ve sürüm metni** gönderilir; host adı, yol ya da kişisel veri gönderilmez ve genel bir User-Agent kullanılır.
- API anahtarı olmadan NVD ~30 saniyede 5 istekle sınırlar. zportscanner bu yüzden istekleri otomatik olarak kısar; `--nvd-api-key` (ya da `NVD_API_KEY`) ile daha hızlı çalışır.

### Örnek

```bash
python zportscanner.py 192.168.1.10 -p 22 -A --min-cvss 9 --poc
```

```text
Scanning 192.168.1.10: 1 port(s), 200 workers, 1.0s timeout
   22/tcp  open  ssh  | OpenSSH 8.2p1 (Ubuntu Linux)
Done in 0.05s: 1 open of 1 scanned.

Fingerprinting services and querying NVD for CVEs on 1 open port(s)...
   22/tcp  open  ssh  | OpenSSH 8.2p1 (Ubuntu Linux)
         - CVE-2023-38408  CVSS 9.8 CRITICAL  [in-range]  https://nvd.nist.gov/vuln/detail/CVE-2023-38408
             import socket
             s = socket.create_connection(('192.168.1.10', 22), timeout=5)
             s.settimeout(5)
             banner = s.recv(1024).decode('utf-8', 'replace').strip()
             s.close()
             print('banner:', banner)
             assert '8.2p1' in banner, 'version changed; re-fingerprint'
             # Confirms OpenSSH 8.2p1 is still exposed on 192.168.1.10:22.

Assessment complete: 1 candidate CVE(s) found. Candidates need manual, authorized confirmation.
```

## Ayar önerileri

- Yerel ağda `-t 0.3` ve `-w 500` taramayı epey hızlandırır.
- İnternet veya yavaş VPN üzerinden yavaş yanıt veren portları kaçırmamak için zaman aşımını artırın (`-t 2`).
- Paketleri sessizce düşüren güvenlik duvarlarında her kapalı port zaman aşımı süresi kadar bekletir. Tarama yavaşsa sebep genellikle budur.

## Nasıl çalışır

Bu bir TCP *connect* taramasıdır: Her port için tam bir TCP el sıkışması dener. Bağlantıyı kabul eden port "açık" sayılır. Reddeden, zaman aşımına uğrayan ya da filtrelenen portlar listelenmez. Yönetici veya root yetkisi gerekmez, ancak hedef bu bağlantıları görebilir ve kaydedebilir.

## Testler

Proje, Python'un standart kütüphanesindeki `unittest` üzerine kurulu bir test
paketiyle gelir — ek bir şey kurmanız gerekmez. **43 testin tamamı tümüyle
çevrimdışı çalışır**: internete ya da herhangi bir dış sunucuya bağlanmaz.
`127.0.0.1` üzerinde kısa ömürlü bir dinleyici, elle hazırlanmış NVD yanıtları
ve monkeypatch'lenmiş bir CVE sorgusu kullanırlar; bu yüzden her yerde güvenle
ve hızlıca çalıştırılabilirler.

### Neyi kapsar

| Dosya | Test | Alan |
|---|---|---|
| `tests/test_zportscanner.py` | 18 | Port-ifadesi ayrıştırma, alan adı çözme, tarama motoru, txt/json/csv çıktı ve CLI (etkileşimli mod dahil) |
| `tests/test_assess.py` | 25 | Servis parmak izleme, NVD sürüm-aralığı filtresi, CVE ayrıştırma, salt-okunur doğrulama parçacıkları ve uçtan uca değerlendirme |

### Çalıştırma

```bash
# Repo kök dizininden. Tüm paketi çalıştır:
python -m unittest discover -s tests

# Aynısı, ama her testi çalışırken listele (ayrıntılı):
python -m unittest discover -s tests -v
```

Başarılı bir koşu `Ran 43 tests in 25.3s` benzeri bir satır ve ardından `OK`
ile biter. (~25 sn'nin neredeyse tamamı, tam-aralık tarama testinin kapalı
localhost portlarını beklemesidir; bu beklenen bir durumdur.)

### Kullanım senaryoları

| Amaç | Komut |
|---|---|
| Her şeyi çalıştır | `python -m unittest discover -s tests` |
| Ayrıntılı çıktı | `python -m unittest discover -s tests -v` |
| Yalnızca tarayıcı testleri | `python -m unittest tests.test_zportscanner` |
| Yalnızca değerlendirme testleri | `python -m unittest tests.test_assess` |
| Tek bir test sınıfı | `python -m unittest tests.test_assess.FingerprintTests` |
| Tek bir test | `python -m unittest tests.test_assess.VersionAppliesTests.test_range_in_range` |
| Adı bir anahtar kelimeyle eşleşen tüm testler | `python -m unittest discover -s tests -k version` |
| İlk hatada dur | `python -m unittest discover -s tests -f` |
| Hızlı akıl sağlığı kontrolü (içe aktarılıp derleniyor mu?) | `python -m py_compile zportscanner.py zp_fingerprint.py zp_vulns.py` |

### Kendi testini ekleme

`tests/` içine bir `test_*.py` dosyası koy, kontrollerini bir
`unittest.TestCase` alt sınıfı içinde `test_*` adlı metotlara yaz; `discover`
bunları otomatik bulur. Var olan dosyaları örnek al: dosya nereden
çalıştırılırsa çalıştırılsın `import zportscanner` çalışsın diye en başta repo
kökünü `sys.path`'e eklerler. Testin açık bir port gerektiriyorsa sabit ya da
dış bir port yerine `127.0.0.1:0` üzerinde bir dinleyici başlat (işletim
sistemi boş bir port seçer) — her testi çevrimdışı tut.

### Sürekli entegrasyon (CI)

GitHub Actions her push ve pull request'te tüm paketi, **Ubuntu, Windows ve
macOS × Python 3.10 ve 3.13** (altı iş) matrisinde çalıştırır. İş akışı
`.github/workflows/tests.yml` dosyasındadır; en son sonucu İngilizce
[README](README.md) başındaki rozette görebilirsiniz.

## Modül olarak kullanım

```python
import zportscanner as zp

target = zp.resolve_target("127.0.0.1")
for result in zp.scan(target, zp.parse_ports("top"), timeout=0.5):
    print(result.port, result.service)
```
