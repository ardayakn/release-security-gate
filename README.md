# Release Security Gate

Trivy taramasından yayın kararı üretme.

![Çalışan uygulama ekranı](screenshot.jpg)

Trivy zafiyet, hatalı yapılandırma ve secret bulgularında HIGH/CRITICAL seviyelerini inceler. Paket ve sürüme bağlı istisnalar süre dolunca geçersiz olur. Gerçek Trivy 0.77.0 öncesi/sonrası raporları ve CycloneDX SBOM dahildir.

## Başlatma

Python 3.9+ ve standart kitaplık yeterli. Web arayüzü için terminalde aşağıdaki komutu çalıştırın ve yazdırılan loopback adresini açın.

```sh
python3 web.py --port 8815
```

Analiz arayüzü `python3 web.py --port 8812` ile de açılır. “Örnek veriyi yükle” ardından “İncele” düğmesiyle baştan sona çalışır. JSON dosyası yüklenebilir; rapor JSON olarak indirilebilir veya yazdırılabilir. Web arayüzü sınırı 2 MB'dır.

## Doğrulama

```sh
python3 -m unittest discover -v
python3 gate.py unsafe-scan.json
```

Bu sürümde 5 otomatik test geçti. Tarayıcıda örnek girdi, analiz ve sonuç görüntüleme akışı doğrulandı. Testler yerel ortamda çalıştırıldı; uzaktaki CI sonucu ayrıca Actions sekmesinde görülmelidir.

## Kullanım örnekleri ve sonuçlar

Gerçek tarama için `python3 scan.py CHECKOUT --output report.json --trivy /path/to/trivy` kullanın. Rapor değerlendirmesi çıkış kodları 0 izin, 1 engel, 2 hatadır.

Dahil edilen `unsafe-scan.json` root kullanıcı kullanan Dockerfile'da HIGH bulgu içerir ve yayın engellenir. `fixed-scan.json` aynı politikadan geçer. `dependency-scan.json` eski lodash sürümüne ait gerçek Trivy çıktısıdır. `sbom.cdx.json` bir gerçek npm lockfile'ından üretilmiştir. Fixture dosyaları kaynak paketinin `resources.zip` arşivinde bulunur.

`exceptions` kaydı id/package/version/expires/owner/reason alanlarını gerektirir. Bitiş günü dahil olmak üzere geçerlidir. Bir sonraki gün politika tekrar engel üretir. `ci.yml`, Actions yolu altında kullanılabilecek sınırlı izinli iş akışıdır.

## Güven sınırı

Politika bilinen tarayıcı çıktısını değerlendirir; exploit edilebilirliği belirlemez. Trivy ayrıca kurulmalıdır. Arayüz taramayı çalıştırmaz; mevcut raporu değerlendirir. Gelecek taramalar veritabanı güncellemeleri nedeniyle farklı sonuç verebilir.

## Geliştirme notu

Aralık 2026'da portföy için geliştirildi. Örnekler sentetiktir. MIT lisansı bu bağımsız çalışma koduna uygulanır.
