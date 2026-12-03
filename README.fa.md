<div dir="rtl">

# هسته‌ی سبک CFnew

[中文](./README.md) · **فارسی**

پراکسی روی Cloudflare می‌ماند و کنترل، آی‌پی تمیز و ساخت اشتراک به یک پنل جدا منتقل شده است. حجم هسته **37,806 بایت** است، حدود 92٪ کمتر از نسخه‌ی کامل قبلی. ترافیک کانفیگ‌ها مستقیم به Worker خودتان وصل می‌شود و از پنل عبور نمی‌کند.

**[باز کردن پنل](https://cfnew.xy.kg/) · [دانلود آخرین نسخه](https://github.com/byJoey/cfnew/releases/latest) · [ویدیوی آموزشی با دوبله‌ی فارسی](https://www.youtube.com/watch?v=8sbCEs_2X3g) · [جدول کامل متغیرها (چینی)](./docs/variables.md)**

شاخه‌ی پیش‌فرض <code dir="ltr">core-only</code> است. نسخه‌ی کامل قدیمی در شاخه‌ی [<code dir="ltr">main</code>](https://github.com/byJoey/cfnew/tree/main) مانده و آخرین انتشار آن [v3.1](https://github.com/byJoey/cfnew/releases/tag/v3.1) است. کد پنل در [cfnew-panel](https://github.com/byJoey/cfnew-panel) است.

## وصل کردن پنل و کلاینت

1. **[cfnew.xy.kg](https://cfnew.xy.kg/)** را باز کنید و **دامنه‌ی Worker** و همان **UUID** را وارد کنید. دامنه را به شکل آدرس ریشه‌ی HTTPS بنویسید، بدون UUID، مسیر یا پارامتر.
2. در تنظیمات، پروتکل، منبع آی‌پی تمیز و نوع خروجی را انتخاب و ذخیره کنید. بدون بایندینگ KV می‌شود اشتراک ساخت، ولی ذخیره‌ی آنلاین کار نمی‌کند.
3. آدرس اشتراکی که پنل می‌سازد را کپی و در کلاینت وارد کنید. آدرس اشتراک روی دامنه‌ی پنل است؛ SNI / Host و ورودی واقعی پراکسی همچنان Worker شماست.

می‌توانید [پنل را خودتان راه بیندازید](https://github.com/byJoey/cfnew-panel). مراحل Vercel و متغیر اختیاری <code dir="ltr">w</code> در همان مخزن آمده؛ <code dir="ltr">w</code> را در پروژه‌ی پنل بگذارید، نه در Worker.

UUID، مسیر سفارشی و لینک کامل اشتراک همه به تنظیمات شما دسترسی می‌دهند؛ آن‌ها را جایی منتشر نکنید.

## بدون دامنه (اختیاری، خودتان تست کنید)

در [ویدیو](https://www.youtube.com/watch?v=8sbCEs_2X3g) روی یک حساب تازه‌ی Cloudflare بدون دامنه امتحان شده است: در پنل گزینه‌ی «فعال‌سازی ECH» را روشن کنید تا آدرس <code dir="ltr">workers.dev</code> در هندشیک دیده نشود. کلاینت باید ECH را بشناسد، مثل هسته‌های جدید mihomo و sing-box.

پیکربندی ECH از طریق DoH گرفته می‌شود و پیش‌فرض پنل <code dir="ltr">https://223.5.5.5/dns-query</code> است که یک DNS چینی است و ممکن است در شبکه‌ی شما باز نشود. در این صورت در پنل «سرور DNS سفارشی» را به یک DoH که برایتان کار می‌کند تغییر دهید.

اگر حساب تازه حتی با Hello World خطای 1101 داد، احتمالاً مشکل از خود حساب است؛ حساب دیگری امتحان کنید یا دامنه وصل کنید.

## کدام فایل را دانلود کنم

برای ویندوز، مک و لینوکس یک فایل است؛ فقط بر اساس روش دیپلوی انتخاب کنید.

| روش دیپلوی | فایل | استفاده |
| --- | --- | --- |
| Cloudflare Pages | [Pages.zip](https://github.com/byJoey/cfnew/releases/latest/download/Pages.zip) | همان فایل zip را آپلود کنید، از حالت فشرده خارج نکنید. داخلش فقط <code dir="ltr">_worker.js</code> است. |
| Cloudflare Workers | [_worker.js](https://github.com/byJoey/cfnew/releases/latest/download/_worker.js) | کل کد ویرایشگر Worker را با آن جایگزین و دیپلوی کنید. |
| بررسی فایل | [SHA256SUMS.txt](https://github.com/byJoey/cfnew/releases/latest/download/SHA256SUMS.txt) | با SHA-256 سالم بودن فایل را چک کنید. |

فایل **Source code (zip / tar.gz)** که GitHub خودش می‌سازد کل مخزن است و نمی‌شود آن را به‌عنوان بسته‌ی Pages آپلود کرد.

## اولین دیپلوی

یک حساب Cloudflare و یک UUID که خودتان ساخته‌اید لازم است. دامنه‌ها و مقادیر نمونه را با مقادیر خودتان عوض کنید.

### روش Cloudflare Pages

1. فایل <code dir="ltr">Pages.zip</code> بالا را دانلود کنید.
2. در داشبورد Cloudflare این مسیر را بروید: <code dir="ltr">Workers &amp; Pages &gt; Create application &gt; Pages &gt; Upload assets</code>. پروژه را بسازید و کل <code dir="ltr">Pages.zip</code> را آپلود و دیپلوی کنید.
3. در <code dir="ltr">Settings &gt; Variables and Secrets</code>، در محیط **Production** متغیر متنی <code dir="ltr">u</code> را با UUID خودتان اضافه کنید. <code dir="ltr">U</code> بزرگ هم قبول است.
4. برای ذخیره‌ی تنظیمات از پنل، یک KV namespace بسازید و در <code dir="ltr">Settings &gt; Bindings</code> با نام <code dir="ltr">C</code> یا <code dir="ltr">c</code> وصلش کنید.
5. مقدار <code dir="ltr">Compatibility date</code> را **<code dir="ltr">2026-01-20</code>** بگذارید. بعد از هر تغییر در متغیرها، بایندینگ‌ها یا این تاریخ، دوباره دیپلوی کنید.
6. با آدرس <code dir="ltr">pages.dev</code> یا دامنه‌ی خودتان، طبق مراحل بالا به پنل وصل شوید.

### روش Cloudflare Workers

1. یک Worker بسازید، اول دیپلوی اولیه را انجام دهید و بعد وارد ویرایشگر کد شوید.
2. فایل <code dir="ltr">_worker.js</code> را دانلود و کل محتوایش را در ویرایشگر جای‌گذاری کنید. فرمت ES Module است؛ <code dir="ltr">import</code> و <code dir="ltr">export default</code> را نگه دارید. HTML صفحه‌ی GitHub را کپی نکنید.
3. در <code dir="ltr">Settings &gt; Variables and Secrets</code>، <code dir="ltr">u</code> را با UUID خودتان اضافه کنید؛ برای ذخیره‌ی آنلاین، بایندینگ KV با نام <code dir="ltr">C</code> یا <code dir="ltr">c</code> بسازید.
4. مقدار <code dir="ltr">Compatibility date</code> را **<code dir="ltr">2026-01-20</code>** بگذارید و دوباره دیپلوی کنید.

اگر صفحه‌ی اصلی Worker فقط **<code dir="ltr">hello</code>** نشان داد، درست است. پنل و اشتراک دیگر روی Worker نیستند و از پنل جدا می‌آیند.

## متغیرهای پرکاربرد

متغیرها در **پروژه‌ی Worker / Pages** تنظیم می‌شوند. به‌جز <code dir="ltr">u</code> و بایندینگ KV، بیشتر تنظیمات را می‌شود مستقیم در پنل عوض کرد.

| متغیر | پیش‌فرض | کاربرد |
| --- | --- | --- |
| <code dir="ltr">u</code> / <code dir="ltr">U</code> | باید خودتان بگذارید | UUID پراکسی، و رمز ورود به پنل. |
| <code dir="ltr">C</code> / <code dir="ltr">c</code> | وصل نیست | بایندینگ KV namespace برای ذخیره‌ی تنظیمات. متغیر متنی نیست. |
| <code dir="ltr">d</code> / <code dir="ltr">D</code> | خالی | مسیر ورود سفارشی به پنل، مثل <code dir="ltr">/Admin/Panel</code>. |
| <code dir="ltr">ev</code>، <code dir="ltr">et</code>، <code dir="ltr">ex</code> | <code dir="ltr">yes</code>، <code dir="ltr">no</code>، <code dir="ltr">no</code> | به ترتیب VLESS WS، Trojan WS و VLESS XHTTP را روشن می‌کنند. |
| <code dir="ltr">p</code> / <code dir="ltr">P</code> | خالی | ProxyIP دلخواه، به شکل <code dir="ltr">host:port</code> یا <code dir="ltr">[IPv6]:port</code>. |
| <code dir="ltr">s</code> / <code dir="ltr">S</code> | خالی | پراکسی خروجی SOCKS5، HTTP یا HTTPS. |
| <code dir="ltr">yx</code> / <code dir="ltr">YX</code> | خالی | فهرست دستی آی‌پی تمیز، هر خط یکی (در پنل: «لیست IP ترجیحی»). |
| <code dir="ltr">freeCpu</code> / <code dir="ltr">FREE_CPU</code> | <code dir="ltr">no</code> | محافظت Free CPU؛ با رسیدن به سقف، اتصال قطع می‌شود. |

ترتیب اولویت: **تنظیمات ذخیره‌شده در KV > متغیر محیطی > پیش‌فرض داخلی**. اگر متغیر محیطی را عوض کردید ولی همان مقدار قبلاً در KV ذخیره شده بود، مقدار KV برنده است.

## پروتکل‌ها و کلاینت‌ها

- ورودی: VLESS WebSocket، Trojan WebSocket، VLESS XHTTP. XHTTP با HTTP/2 و حالت **<code dir="ltr">stream-one</code>** کار می‌کند.
- خروجی: مستقیم، ProxyIP، SOCKS5، HTTP، HTTPS. UDP عمومی و QUIC پشتیبانی نمی‌شود؛ فقط DNS روی VLESS.
- فرمت اشتراک: Base64 / V2Ray، Clash، Stash، sing-box (نسخه‌ی 1.12 به بالا)، Surge، Loon، Quantumult X.
- برای Clash / Mihomo، sing-box، Loon و Quantumult X متغیر **<code dir="ltr">ev=yes</code>** را نگه دارید. این فرمت‌ها XHTTP را به WS تبدیل می‌کنند؛ اگر فقط <code dir="ltr">ex</code> روشن و <code dir="ltr">ev</code> خاموش باشد، کانفیگ VLESS ساخته‌شده کار نمی‌کند.
- برای Surge متغیر **<code dir="ltr">et=yes</code>** را روشن کنید؛ اشتراک Surge فقط Trojan می‌دهد.

## آی‌پی تمیز

منبع‌های پیش‌فرض پنل برای اپراتورهای چین انتخاب شده‌اند. کاربران ایران بهتر است آی‌پی تمیزی که خودشان اسکن کرده‌اند را در <code dir="ltr">yx</code> (در پنل: «لیست IP ترجیحی») بنویسند، هر خط یکی:

<div dir="ltr">

```text
104.16.1.1:443#IPv4
[2606:4700::1111]:8443#IPv6
```

</div>

آی‌پی تمیز فقط آدرسی را که کلاینت به آن وصل می‌شود عوض می‌کند؛ Host / SNI همچنان دامنه‌ی Worker شماست.

## ورود با مسیر سفارشی

با <code dir="ltr">d=/Admin/Panel</code>، در پنل عمومی به‌جای UUID مسیر <code dir="ltr">/Admin/Panel</code> را بنویسید. حروف بزرگ و کوچک باید دقیقاً یکی باشد.

## ارتقا از نسخه‌ی کامل قدیمی

1. از کد قبلی Worker نسخه‌ی پشتیبان بگیرید و <code dir="ltr">u</code>، بایندینگ KV، دامنه و <code dir="ltr">Compatibility date</code> را یادداشت کنید.
2. <code dir="ltr">_worker.js</code> یا <code dir="ltr">Pages.zip</code> جدید را آپلود کنید، **همان UUID و همان بایندینگ KV را نگه دارید**، تاریخ را <code dir="ltr">2026-01-20</code> بگذارید و دوباره دیپلوی کنید.
3. **اشتراک را دوباره از پنل کپی کنید.** آدرس‌های قدیمی <code dir="ltr">https://WORKER-DOMAIN/UUID/sub</code> دیگر اشتراک نمی‌دهند.

## مشکلات رایج

| مشکل | اول این‌ها را چک کنید |
| --- | --- |
| Worker فقط <code dir="ltr">hello</code> نشان می‌دهد | عادی است. از پنل وارد شوید. |
| پنل وصل نمی‌شود | دامنه از اینترنت باز می‌شود؟ <code dir="ltr">u</code> دیپلوی شده؟ UUID یکی است؟ در مسیر سفارشی، حروف بزرگ و کوچک مهم است. |
| اشتراک ساخته می‌شود ولی ذخیره نمی‌شود | KV با نام <code dir="ltr">C</code> یا <code dir="ltr">c</code> به محیط Production وصل شده و بعدش دوباره دیپلوی کرده‌اید؟ |
| اشتراک قدیمی Worker کار نمی‌کند | اشتراک را دوباره از پنل کپی کنید. |
| تغییر متغیر اثر ندارد | دوباره دیپلوی کنید و ببینید مقدار KV جایش را نگرفته باشد. |
| دانلود بعد از مدتی قطع می‌شود | محافظت Free CPU را خاموش کنید. |
| آپلود Pages خطا می‌دهد | از <code dir="ltr">Pages.zip</code> صفحه‌ی انتشار استفاده کنید، نه بسته‌ی سورس. |

## منبع و ارتباط

بر پایه‌ی [zizifn/edgetunnel](https://github.com/zizifn/edgetunnel) ساخته شده است؛ بخش ProxyIP از [cmliu](https://github.com/cmliu) الهام گرفته است. جزئیات منابع در [README چینی](./README.md) آمده است.

[وبلاگ](https://joeyblog.net) · [YouTube](https://youtube.com/@joeyblog) · [Telegram](https://t.me/+ft-zI76oovgwNmRh)

این پروژه برای یادگیری و پژوهش در فناوری شبکه است. قوانین محلی و شرایط استفاده‌ی سرویس‌ها را رعایت کنید.

</div>
