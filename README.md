# نصب‌گر Fragment Ads

این مخزن نصب‌کننده‌ای برای Ubuntu دارای `systemd` است: روی سرور تازه Sanaei 3x-ui را از انتشار رسمی نصب می‌کند؛ اگر نصب سازگار Sanaei از قبل وجود داشته باشد، از نصب یا ارتقای پنل صرف‌نظر می‌کند. سپس فقط دستهٔ تبلیغات را از پنج VLESS outbound موجود در یک feed JSON به‌صورت متوازن عبور می‌دهد. ترافیک عادی مستقیم می‌ماند؛ social و Telegram مسدود می‌شوند. اسکریپت‌ها صرفاً روی سروری اجرا می‌شوند که مدیر آن‌ها را صریحاً اجرا کند؛ این مخزن هیچ VPS واقعی را تغییر نمی‌دهد.

## نصب

مخزن را کامل دریافت و بازبینی کنید؛ دستور زیر فایل دانلودشده را مستقیماً اجرا نمی‌کند:

```bash
sudo apt-get update
sudo apt-get install -y git
git clone https://github.com/fatidev1993/Fragment_Ads.git
cd Fragment_Ads
less install.sh
sudo bash install.sh
```

نصب‌گر فقط روی Ubuntu مجهز به systemd و معماری‌های `x86_64` یا `ARM64` ادامه می‌دهد. در نصب تازه، آخرین انتشار پایدار رسمی Sanaei از GitHub دریافت و SHA-256 آن پیش از استخراج کنترل می‌شود؛ مسیرهای archive نیز پیش از استخراج بررسی می‌شوند. مشخصات ورود پنل تازه به‌طور تصادفی ساخته و root-only در `/etc/x-ui/panel-credentials.env` ذخیره می‌شوند. نصب موجود باید ساختار، دیتابیس، template و سرویس سازگار داشته باشد؛ در غیر این صورت نصب‌گر بدون overwrite متوقف می‌شود. نصب یا ارتقای Sanaei موجود انجام نمی‌شود.

پس از شروع، فقط نشانی HTTPS فایل JSON روی پورت 443 به‌شکل ورودی مخفی پرسیده می‌شود؛ پراکسی، SOCKS یا HTTP prompt ندارد. لینک در خروجی یا log چاپ نمی‌شود و با مجوز root-only در `/etc/x-ui/ads-feed.url` ذخیره می‌شود. URL باید به نشانی عمومی resolve شود؛ میزبان محلی، خصوصی یا link-local پذیرفته نمی‌شود.

## قالب و اعتبارسنجی feed

Feed باید JSON معتبر UTF-8 و شامل دقیقاً پنج VLESS outbound باشد؛ فهرست می‌تواند مستقیماً ریشهٔ JSON باشد یا در ویژگی `outbounds` قرار گیرد. از هر outbound فقط مشخصات مجاز سرور، UUID، encryption/flow، transport و security استخراج می‌شود. سایر کلیدها و outboundهای غیر-VLESS به Xray منتقل نمی‌شوند؛ `inbounds`، `routing`، redirect، socket/dialer dependency و `proxySettings` از feed پذیرفته یا اجرا نمی‌شوند.

نسخهٔ فعلی فقط یک سرور و یک user برای هر VLESS outbound و transportهای TCP، WebSocket یا gRPC با security نوع none، TLS یا REALITY را می‌پذیرد. رمزگذاری VLESS باید `none` باشد؛ TLS ناامن، flow/transport نامعتبر، JSON خراب، UUID نامعتبر و تعداد endpoint متفاوت از پنج باعث توقف می‌شود. برای حفظ fail-closed، فیلدهای ناسازگار یا dependencyهای مبهم را به‌صورت دستی به تنظیمات اضافه نکنید.

پس از اعتبارسنجی کامل، JSON خام در `/opt/xui-egress/feed.json` با مجوز `0600` ذخیره می‌شود. UUIDهای استخراج‌شده فقط در فایل‌های موقت root-only و دیتابیس Sanaei در `/etc/x-ui/x-ui.db` قرار می‌گیرند. URL، JSON feed، UUID یا جزئیات پاسخ feed در خروجی/log چاپ نمی‌شود. از کپی‌کردن feed یا UUID در issue، README یا commit عمومی خودداری کنید.

## مسیرها و رفتار ترافیک

- outboundهای ساخته‌شده از پنج endpoint در balancer Xray قرار می‌گیرند؛ انتخاب تصادفی بین هر پنج endpoint انجام می‌شود.
- `CATEGORY-ADS-ALL` از geosite Chocolate4U به این balancer می‌رود.
- محافظ‌های private-IP و BitTorrent حفظ می‌شوند؛ قاعده‌های social و Telegram و سپس تبلیغات بلافاصله بعد از آن‌ها قرار می‌گیرند تا ruleهای معمولی بعدی نتوانند ترافیک تبلیغاتی را از مسیر مستقیم عبور دهند.
- سایر ترافیک عادی از outbound مستقیم استفاده می‌کند. قاعدهٔ catch-all غیرمستقیم ناسازگار است و باعث توقف می‌شود.
- برای تشخیص مقصد دامنه‌ای، sniffing inboundهای موجود با `routeOnly` فعال می‌شود. sniffing مقصد اتصال را تغییر نمی‌دهد.
- inboundهای جدیدی که بعداً در پنل می‌سازید به‌طور خودکار از این تغییرات ارث نمی‌برند؛ برای مسیریابی دامنه‌ای، sniffing را در تنظیمات همان inbound فعال کنید.
- UDP/QUIC تضمین نمی‌شود؛ پشتیبانی آن به transport/security واقعی endpointها و نسخهٔ Xray وابسته است. نصب‌گر عمداً UDP را مفروض نمی‌گیرد.

Geodata تبلیغات و social از Chocolate4U گرفته می‌شود و `CATEGORY-ADS-ALL`, `social` و `telegram` در geosite و `telegram` در geoip باید موجود باشند. SHA-256 sidecar همان انتشار، پیش از استفاده بررسی می‌شود؛ checksum ناموجود/نامعتبر یا دستهٔ مفقود باعث توقف می‌شود. فایل‌های پایهٔ geoip/geosite Sanaei نیز برای محافظ‌های داخلی در کنار فایل‌های Chocolate4U باقی می‌مانند.

## به‌روزرسانی دستی

هیچ feed، geodata یا panel update خودکاری فعال نیست. برای همگام‌سازی دستی feed ذخیره‌شده:

```bash
sudo fragment-ads-update-feed
```

این دستور URL ذخیره‌شده را بدون نمایش دریافت می‌کند، پاسخ کامل و هر پنج endpoint را اعتبارسنجی می‌کند، template candidate را می‌سازد و با `xray run -test` می‌آزماید. سپس از دیتابیس/template/feed نسخهٔ پشتیبان می‌گیرد، feed را اتمیک جایگزین و `xrayTemplateConfig` را در تراکنش SQLite همگام می‌کند. فقط تغییر در payload یا template موجب restart می‌شود؛ سرویس غیرفعال پیش از اجرا غیرفعال می‌ماند. خطای fetch، schema، checksum، Xray یا runtime باعث rollback به feed و template قبلی می‌شود. پیام خطا عمداً URL و محتوای محرمانه را حذف می‌کند.

برای به‌روزرسانی جداگانهٔ geodata:

```bash
sudo fragment-ads-update-geodata
```

این فرمان نیز checksum و categoryها را بررسی می‌کند، قبل از جایگزینی Xray را می‌آزماید و نسخهٔ قبلی geodata را پشتیبان می‌گیرد.

پشتیبان‌ها زیر `/etc/x-ui/backups/` با مجوز root-only نگهداری می‌شوند. برای بررسی وضعیت:

```bash
sudo systemctl status x-ui
sudo ls -l /etc/x-ui/backups
```

## زمان‌بندی اختیاری

نصب‌کننده timer را فعال نمی‌کند. اگر بعداً خواستید feed هر پنج دقیقه به‌طور خودکار بررسی شود، پس از نصب:

```bash
sudo fragment-ads-enable-feed-timer
```

این کار systemd timer را صریحاً فعال می‌کند. برای توقف و حذف timer:

```bash
sudo systemctl disable --now fragment-ads-feed-update.timer
sudo rm -f /etc/systemd/system/fragment-ads-feed-update.timer
sudo rm -f /etc/systemd/system/fragment-ads-feed-update.service
sudo systemctl daemon-reload
```

به‌روزرسانی geodata یا Sanaei با این timer انجام نمی‌شود.

## آزمون محلی

آزمون‌ها فقط ساختار/قواعد و رفتار پایگاه داده را با دادهٔ آزمایشی بررسی می‌کنند و به سرور یا feed واقعی وصل نمی‌شوند:

```bash
python3 -m unittest discover -s tests -v
bash -n install.sh scripts/update-feed.sh scripts/update-geodata.sh scripts/enable-feed-timer.sh
```
