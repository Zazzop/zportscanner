# zportscanner

Saf Python ile yazılmış, tek dosyalık hızlı bir TCP port tarayıcı. Ek paket ya da kurulum gerekmez.

[English](README.md)

> **Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız sistemleri tarayın.** Başkasına ait sistemleri taramak yasal sorun doğurabilir ve çoğu sağlayıcının kullanım şartlarına aykırıdır.

## Özellikler

- **Hızlı ve kaynak dostu**: Sınırlı bir iş parçacığı havuzu kullanır (varsayılan 200 bağlantı). 1–65535 arası tam tarama bile 65 bin iş parçacığı açmaz.
- **Esnek port listesi**: `80`, `1-1024`, `22,80,443`, `top` (yaklaşık 100 yaygın port), `all` ya da bunların karışımı.
- Açık portlar için **servis adı**, isteğe bağlı **banner okuma** (`-b`).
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
python zportscanner.py HOST [-p SPEC] [-t SEC] [-w N] [-b] [-6] [-o DOSYA] [-f BICIM] [-q]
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
- **json**: Hedef, IP, tarama zamanı, taranan port sayısı, süre ve her açık portun servis ve banner bilgisi.
- **csv**: `host,ip,port,service,banner` sütunları. Excel'de doğrudan açılır.

## Ayar önerileri

- Yerel ağda `-t 0.3` ve `-w 500` taramayı epey hızlandırır.
- İnternet veya yavaş VPN üzerinden yavaş yanıt veren portları kaçırmamak için zaman aşımını artırın (`-t 2`).
- Paketleri sessizce düşüren güvenlik duvarlarında her kapalı port zaman aşımı süresi kadar bekletir. Tarama yavaşsa sebep genellikle budur.

## Nasıl çalışır

Bu bir TCP *connect* taramasıdır: Her port için tam bir TCP el sıkışması dener. Bağlantıyı kabul eden port "açık" sayılır. Reddeden, zaman aşımına uğrayan ya da filtrelenen portlar listelenmez. Yönetici veya root yetkisi gerekmez, ancak hedef bu bağlantıları görebilir ve kaydedebilir.

## Testler

```bash
python -m unittest discover -s tests -v
```

Testler yalnızca `127.0.0.1` adresine bağlanır. GitHub Actions her push'ta testleri Windows, Linux ve macOS'ta çalıştırır.

## Modül olarak kullanım

```python
import zportscanner as zp

target = zp.resolve_target("127.0.0.1")
for result in zp.scan(target, zp.parse_ports("top"), timeout=0.5):
    print(result.port, result.service)
```
