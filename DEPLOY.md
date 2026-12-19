# NS TEAM — Deployment Guide (nsteam.site)

ফাইল: `worker.js`, `wrangler.toml`, `schema.sql`, এই `DEPLOY.md`

## 0. আগে যা লাগবে
- Node.js 18+ এবং Cloudflare account; `nsteam.site` Cloudflare-এ active zone হিসেবে যোগ করা (nameserver বসানো)
- Telegram-এ @BotFather থেকে বট বানানো → **BOT_TOKEN** ও **bot username**
- আপনার নিজের **Telegram User ID** (Main Admin হবে) — যেমন @userinfobot থেকে
- আপনার অফিসিয়াল লোগো ফাইল `logo.png` (অপরিবর্তিত)

```bash
npm i -g wrangler
wrangler login
```

## 1. D1 database
```bash
wrangler d1 create nsteam-db
```
আউটপুটের `database_id` কপি করে `wrangler.toml`-এর `REPLACE_WITH_D1_DATABASE_ID` জায়গায় বসান।

## 2. Schema প্রয়োগ
```bash
wrangler d1 execute nsteam-db --remote --file=schema.sql
```

## 3. R2 (private backup storage + logo)
```bash
wrangler r2 bucket create nsteam-backups
wrangler r2 object put nsteam-backups/assets/logo.png --file=./logo.png --content-type=image/png --remote
```
বাকেটে কখনো public domain / `r2.dev` access চালু করবেন না। লোগো শুধু Worker-এর `/logo.png` দিয়ে দেখানো হয়, কোনো কোডে আঁকা/পরিবর্তন করা হয় না। লোগো না থাকলে শুধু "NS TEAM" লেখা দেখায়।

## 4. wrangler.toml সম্পাদনা
`[vars]`-এ বসান: `MAIN_ADMIN_ID` (আপনার Telegram ID) ও `BOT_USERNAME` (@ ছাড়া)।

## 5. Secrets (কোডে বা toml-এ রাখবেন না)
```bash
wrangler secret put BOT_TOKEN          # BotFather-এর টোকেন
wrangler secret put TG_WEBHOOK_SECRET  # শুধু a-z A-Z 0-9 দিয়ে ৩২+ অক্ষরের random স্ট্রিং
wrangler secret put SECRETS_KEY        # ৩২+ অক্ষরের random স্ট্রিং (API credential এনক্রিপশনের জন্য; হারালে API credential আবার দিতে হবে)
```

## 6. Deploy (Worker + Durable Object + Cron + Custom Domain একসাথে)
```bash
wrangler deploy
```
- `routes` + `custom_domain = true` থাকায় `nsteam.site` ও `www.nsteam.site`-এর DNS/সার্টিফিকেট Cloudflare নিজেই বানায়।
- Durable Object `Hub` migration `v1` (`new_sqlite_classes`) প্রথম deploy-তেই তৈরি হয়।
- WebSocket-এর জন্য আলাদা কিছু চালু করতে হয় না; Worker `/ws` পথে upgrade গ্রহণ করে।
- Cron: `* * * * *` (API poll + assignment expiry) এবং `0 20 * * *` (UTC) = ঢাকার রাত ০২:০০ (auto backup + ৭ দিনের পুরনো traffic মোছা)।

## 7. Telegram webhook সেট
```bash
curl "https://api.telegram.org/bot<BOT_TOKEN>/setWebhook?url=https://nsteam.site/tg/<TG_WEBHOOK_SECRET>"
```
`{"ok":true,...}` আসতে হবে।

## 8. প্রথম চালু ও টেস্ট
1. বটে `/start` দিন (এতে আপনার অ্যাকাউন্ট তৈরি হয়)।
2. `https://nsteam.site` → Login → Telegram ID দিন → বট কোড পাঠাবে → কোড দিন।
3. লগইন থাকা অবস্থায় `https://nsteam.site/admin` খুলুন (Main Admin ছাড়া সবার জন্য সাধারণ 404)।
4. Admin → Services (যেমন Facebook) → Numbers → TXT আপলোড (Service, Range, Normal/Premium rate)।
5. অন্য একটি Telegram অ্যাকাউন্টে বট `/start` দিয়ে (referral link দিয়েও টেস্ট করুন) Get Number চালান।
6. Admin → Settings: Withdrawal ON, minimum, max numbers, duration, referral %, Premium (শুরুতে OFF)।
7. Admin → Withdrawals → Payment method যোগ → ইউজার থেকে রিকোয়েস্ট → Approve/Reject।

## 9. API (SMS/Event provider) সংযোগ
Admin → API → Add। দুইটি generic mode আছে; আপনার প্রদত্ত ডকুমেন্ট অনুযায়ী field নাম মেলাতে হবে:
- **webhook**: provider আমাদের `https://nsteam.site/api/ingest/<id>`-এ POST করবে; body-র HMAC-SHA256 (hex) নির্দিষ্ট header-এ (ডিফল্ট `x-signature`) থাকতে হবে। Signing secret admin panel-এ দিন।
- **poll**: আমরা প্রতি মিনিটে https URL fetch করি; প্রয়োজনীয় header (যেমন Authorization) JSON আকারে দিন।
Field mapping: `event_id`, `number`, `message`, `timestamp` (JSON path, যেমন `data.items` / `to`)। আপনার API ডকুমেন্ট পাঠালে নির্দিষ্ট adapter বানিয়ে দেব।

## 10. Backup ও Restore (শুধু Main Admin)
- **Create Backup**: private R2-তে JSON ফাইল সংরক্ষণ হয়।
- **⬇ Create & download to this device**: ব্যাকআপ বানিয়ে সরাসরি আপনার ফোন/কম্পিউটারে ডাউনলোড হয়।
- তালিকার **Download** বাটন যেকোনো পুরনো ব্যাকআপ ফোন/কম্পিউটারে নামায়। ডাউনলোড করা ফাইল নিজের কাছে নিরাপদ রাখুন (এতে ইউজার ডেটা আছে, তবে secret/token নেই)।
- **Restore**: R2-এর ফাইল থেকে অথবা ফোন/কম্পিউটারের ফাইল আপলোড করে। ধাপ: বর্তমান DB-র safety backup → ফাইল validate ও compatibility check → `RESTORE` টাইপ করে নিশ্চিতকরণ → restore → integrity/foreign-key/row-count যাচাই। ব্যর্থ হলে স্বয়ংক্রিয় rollback।
- Restore-এর পর সব ইউজার/অ্যাডমিন লগআউট হয় (session ব্যাকআপে থাকে না) — আবার লগইন করুন। API credential ব্যাকআপে নেই, restore-এর পরে প্রয়োজন হলে আবার দিন।
- অতিরিক্ত নিরাপত্তা হিসেবে মাঝেমধ্যে চালান: `wrangler d1 export nsteam-db --remote --output=full.sql`; D1 Time Travel-ও ব্যবহার করা যায়।

## 11. সীমাবদ্ধতা (সততার সাথে)
- কোডটি mock D1/R2 (SQLite) দিয়ে ৫৪টি স্বয়ংক্রিয় টেস্টে যাচাই করা হয়েছে (login, assignment, duplicate, event, balance, referral, withdrawal, permission, backup/restore)। **আসল Cloudflare-এ আপনার প্রথম deploy-এ উপরের টেস্ট তালিকা একবার হাতে চালিয়ে দেখুন**; ব্রাউজার UI আমি বাস্তব ডিভাইসে চালিয়ে দেখিনি।
- স্পেক অনুযায়ী verification/OTP-ধাঁচের মেসেজ সার্ভারে বাতিল হয়, সংরক্ষণ বা প্রদর্শন হয় না।
- Number আপলোড প্রতি ফাইলে সর্বোচ্চ ১০,০০০ লাইন। দেশ শনাক্তকরণ calling-code তালিকা থেকে; `+1` সবসময় US ধরা হয়।
- ব্যাকআপ এক D1 batch-এ নেওয়া হয় (consistent snapshot) যতক্ষণ প্রতি table ২০,০০০ সারির মধ্যে; বড় হলে পাতা ধরে নেয় এবং ফাইলে `"consistent": false` লেখা থাকে।
- PDF রিপোর্টে শুধু Latin অক্ষর পূর্ণ দেখায় (বাংলা নাম `?` হবে)।
- Premium অনুমোদিত rate/commission, rate-সংরক্ষণ, ৭ দিনের traffic মোছা — সবই কোডে আছে; প্রতিটি transaction-এ ব্যবহৃত rate সংরক্ষিত।
