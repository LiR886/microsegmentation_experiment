# Фінальний експеримент — адаптивна графова мікросегментація

> **Це новий, автономний дослідний пакет.** Він не перезаписує твої старі експерименти `experiment6_mininet_caldera` і `lanl_ovs_experiment`. У ньому дві чітко розділені серії: (A) **повністю автоматизоване Mininet/OVS-порівняння п'яти політик** із перевіркою TCP; (B) **додаткова Caldera T1046** зі справжніми агентами Sandcat, яку оператор запускає через вже встановлений Caldera UI. **Серія B не запускається автоматично і не вважається виконаною, доки не є звіту Caldera Operations.**

## Що саме досліджується

- Політики: `none` (нічого не блокувати); `static` (глобальні порти 445 і 5985); `heuristic` (відоме після сигналу джерело h1 і порти 22, 445, 5985); `graph` (мінімальний незважений розріз графа за спостереженнями попереднього інтервалу); `context` (мінімальний розріз з більшою ціною блокування відомих дозволених пар).
- Мережа: 6 Mininet-вузлів `h1..h6`, **s1** — data-сегмент `10.77.0.0/24`, **sm** — management `172.31.250.0/24`. Caldera Docker, якщо є, використовує тільки management мережу.
- Всі реальні TCP-пакети надсилаються **лише** до тестових TCP-заглушок усередині Mininet. Це не SMB, SSH, WinRM, exploitation, ransomware чи підтверджене lateral movement.
- П'ять синтетичних дослідних сценаріїв: `chain`, `parallel`, `unseen_route`, `shared_bottleneck`, `incomplete_allowlist`. У кожному є **відомі під час вибору правил** трійки (`train`) і **наступні** TCP-проби (`evaluate`). Позначки `authorized/unapproved` застосовуються лише під час оцінки, а не під час формування політик.
- Показники: число структурних шляхів h1 → h6 (макс. чотири ребра), кількість заблокованих *штучно визначених* дозволених / недозволених сервісних трійок, кількість правил, лічильники пакетів DROP з OVS, тривалість викликів встановлення правил.
- Кожен режим починається з **очищеної таблиці правил s1**, а кожна контрольна проба перед політикою повинна бути OPEN. Якщо базова проба не пройде — експеримент зупиняється, а не домальовує успішні дані.

## 1. Перенесення ZIP із Lenovo до Ubuntu Server VM

Усі кроки **на Lenovo** виконуються в терміналі з запрошенням `lisa@lisa-82L5-00CPMX`, а **віртуальній Ubuntu Server** — в SSH із `ubuntu12@ubuntu12`.

1. Поклади архів `final_microsegmentation_study.zip` на робочий стіл Lenovo (`~/Desktop/`).
2. У **терміналі Lenovo**, поки VM запущена:

```bash
scp -P 2222 ~/Desktop/final_microsegmentation_study.zip ubuntu12@127.0.0.1:~
ssh -p 2222 ubuntu12@127.0.0.1
```

3. У **SSH Ubuntu Server**:

```bash
cd ~
mkdir -p ~/final_microsegmentation_work
cd ~/final_microsegmentation_work
unzip ~/final_microsegmentation_study.zip
cd final_microsegmentation_study
pwd
ls
```

Очікуваний робочий шлях: `/home/ubuntu12/final_microsegmentation_work/final_microsegmentation_study`. **Не розпаковуй поверх старого `experiment6_mininet_caldera`.**

## 2. Підготовка і швидкі тести (Ubuntu Server)

Заверши старий `interactive.py` (`exit` у `mininet>`), і тільки після цього очищуй попередню топологію. Перевір, що VM ізольована: *фізичний мережевий інтерфейс не додавався до OVS мостів*. Якщо на тій самій VM є інші Mininet-стенди, закрий їх: `mn -c` зачіпає всі Mininet-топології.

```bash
sudo apt update
sudo apt install -y python3-networkx mininet openvswitch-switch unzip
sudo systemctl start openvswitch-switch
python3 preflight.py
python3 -m unittest discover -s tests -v
python3 final_study.py --dry-run
```

Тести завершуються `OK`. `--dry-run` лише друкує правила — **це не мережевий експеримент і не експериментальний результат для магістерської**.

Якщо `networkx` не імпортується, повтори `sudo apt install python3-networkx` і перевір `sudo python3 -c 'import networkx, mininet'`. Немає потреби активувати `.venv`: для Mininet у VM використовуємо системний `python3` з `apt`.

## 3. Серія A — автоматичні реальні TCP і OpenFlow (рекомендовано спочатку)

У **SSH Ubuntu Server**, у каталозі `~/final_microsegmentation_work/final_microsegmentation_study`:

```bash
sudo mn -c
sudo python3 final_study.py --scenario chain --mode all --repeats 1 --confirm-isolated
```

Один пробний прогін: всі п'ять режимів на `chain`. У виводі буде `RESULT: .../results/final_<час>`. **Фактичні значення не передбачені наперед: перевір, що `metadata.json` має `complete: true` і `completed_trials: 5`.**

Потім остаточна серія **5 сценаріїв × 5 політик × 3 технічні повтори = 75 прогонів**:

```bash
sudo mn -c
sudo python3 final_study.py --scenario all --mode all --repeats 3 --confirm-isolated
```

**Не запускай одночасно** `interactive.py`, `experiment.py`, `lanl_mininet_replay.py` або інші програми, що змінюють `s1`. Повторення не робить 75 прогонів незалежними атаками — це контрольовані лабораторні вимірювання в одній VM.

Відкрий вивід:

```bash
cd ~/final_microsegmentation_work/final_microsegmentation_study
ls -td results/final_* | head
RESULT_DIR="$(ls -td results/final_* | head -1)"
cat "$RESULT_DIR/summary.csv"
cat "$RESULT_DIR/metadata.json"
```

Результати:

- `summary.csv` — підсумок **за сценарієм і політикою**;
- `trials.csv` — **кожний** технічний прогін, включно з `drop_packets`;
- `probes.csv` — **кожна** проба до/після;
- `runs.json` — усі вибрані правила, ціни та фактичні лічильники;
- `metadata.json` — протокол, параметри, обмеження, ознака завершеності;
- `ovs_last_policy.txt` — дамп після останнього прогону (повні дампи також містяться в `runs.json`).

### Як читати результат

**Сценарій `shared_bottleneck`:** Graph може блокувати дозволене вузьке місце; Context враховує його в allowlist і має можливість вибрати інший, дорожчий за кількістю правил розріз. **Сценарій `unseen_route`:** Graph/Context можуть пропустити новий двокроковий шлях, оскільки його не було у `train`, тоді як Static знає порт 445 наперед. **Сценарій `incomplete_allowlist`:** перевіряє, що контекстна політика теж може порушити дозволений доступ.

Важливо: для лабораторних сценаріїв `authorized_blocked` має еталон, але це **заданий дослідником сценарій**, не FPR на корпоративному трафіку. `policy_ms` вимірює час виконання команд встановлення правил, а не затримку від виявлення ransomware до реагування. `path_reduction_pct` — скорочення *потенційних статичних шляхів до h6*, а не частка реальних зупинених атак.

## 4. Серія B — справжні T1046-операції MITRE Caldera (додатковий незалежний журнал)

**Це окремий режим. Не запускай його, доки серія A не завершена.** Він спирається на існуючий Docker-контейнер `microseg-caldera` і твої Sandcat агенти. Якщо раніше Caldera вже встановлювалася — повторно встановлювати Caldera та перезбирати Docker-образ **не потрібно**.

### 4.1. За потреби встанови лабораторні abilities (один раз)

У **SSH Ubuntu Server**:

```bash
sudo docker ps --filter name=microseg-caldera
bash caldera/install_profiles.sh
```

Скрипт шукає **наявний** Caldera checkout за шляхом `~/caldera-lab-5.3.0`. Він копіює чотири визначені лабораторні T1046 abilities у checkout і, якщо виявить сумісну структуру контейнера, у наявний контейнер. **Не видаляє і не пересоздає Docker-контейнер.** Якщо шлях/образ відрізняється — зупинись і перевір структуру замість випадкових команд. Коли копіювання успішне й **немає запущеної Operation**:

```bash
sudo docker restart microseg-caldera
sudo docker logs --tail 30 microseg-caldera
```

### 4.2. Запусти стенд із Sandcat — три термінали

**Термінал A, SSH Ubuntu Server:**

```bash
cd ~/final_microsegmentation_work/final_microsegmentation_study
sudo mn -c
sudo python3 interactive.py
```

З'явиться `mininet>`; **не закривай термінал A**.

**Термінал B, звичайний Lenovo (не всередині Ubuntu Server):**

```bash
ssh -L 8888:127.0.0.1:8888 -p 2222 ubuntu12@127.0.0.1
```

Відкрий на Lenovo у браузері `http://127.0.0.1:8888`; це Caldera UI через SSH-тунель. Якщо порт 8888 уже зайнятий на Lenovo, можна вказати `-L 8889:127.0.0.1:8888` і відкрити `http://127.0.0.1:8889`.

У Caldera → **Agents** перевір, що під'єдналися агенти хостів **h1, h2, h3, h4**. Якщо вони зникли після запуску нового Mininet (агенти в попередніх namespace завершилися), у Caldera UI → Agents → Deploy an agent → Sandcat → Linux згенеруй команду з contact URL **`http://172.31.250.1:8888`**. Запускай лише з відповідного хоста в `mininet>`: `h1 ...`, `h2 ...`, `h3 ...`, `h4 ...`, а потім перевір їхні heartbeat і **окремі** групи/ідентифікатори (наприклад, `experiment6-h1`). **Не запускай усі abilities на всіх агентах.** Команди деплою залежать від конкретної Caldera інсталяції, тому тут їх не вигадано.

У Caldera → **Adversaries** повинні бути чотири окремі профілі:

- `EXP6 CH4 LAB T1046 h1 only` — лише агент h1 → h2 TCP 22;
- `EXP6 CH4 LAB T1046 h2 only` — лише агент h2 → h3 TCP 445;
- `EXP6 CH4 LAB T1046 h3 only` — лише агент h3 → h6 TCP 5985;
- `EXP6 CH4 LAB T1046 h4 only` — **дозволений контроль** h4 → h2 TCP 22.

**Термінал C, нове SSH-підключення з Lenovo:**

```bash
ssh -p 2222 ubuntu12@127.0.0.1
cd ~/final_microsegmentation_work/final_microsegmentation_study
```

### 4.3. Зафіксуй навчальні спостереження з реальної Caldera

У **терміналі C**:

```bash
sudo python3 caldera_live.py capture \
  --output ~/final_caldera_training.json \
  --confirm-isolated
```

Коли побачиш `OBSERVATION READY`, у Caldera UI запусти окрему Operation на **кожній** із чотирьох агентських груп із відповідним adversary. Дочекайся завершення всіх операцій у Caldera (перевір завершення abilities в інтерфейсі). **Лише після цього** натисни Enter у C.

Перевір:

```bash
cat ~/final_caldera_training.json
```

`observed_training_edges` мають містити ті зв'язки, SYN яких OVS справді побачив. Якщо список порожній — це не успішне вимірювання: перевір агентів, мережу та Caldera Operations. Збережи й експортуй **звіти Caldera Operations** окремо: самі лічильники OVS не доводять, що пакети надіслала саме Caldera.

### 4.4. Повтори Caldera Operations для всіх п'яти політик

**У терміналі C:**

```bash
sudo python3 caldera_live.py evaluate \
  --training ~/final_caldera_training.json \
  --mode all \
  --output ~/final_caldera_modes.json \
  --confirm-isolated
```

Програма оголосить режим `none`, `static`, `heuristic`, `graph`, `context` **по черзі**. Для кожного режиму **заново** запусти ті самі чотири Caldera Operations на відповідних агентських групах, дочекайся їх завершення та натисни Enter у терміналі C. Вона зніме лічильники `DROP`, SYN/SYN-ACK та збере JSON. Не натискай Enter до завершення операцій; не допускай виконання операцій попереднього режиму в наступному.

```bash
cat ~/final_caldera_modes.json
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

**ВАЖЛИВО:** скрипт **не запускає Caldera через API**, а контролює лише OVS. Він не може автоматично підтвердити ідентифікатори Operations чи їхній успіх. У `final_caldera_modes.json` це прямо зазначено полем `caldera_operation_export_attached: false`. Додай до доказів експорт операцій із UI та час їх запуску. Якщо Caldera під час першої спроби хибно вказує іншу групу агентів — дані такого прогону не слід приймати як валідні.

Після завершення в терміналі A:

```text
mininet> exit
```

## 5. Як зберегти результати на основний Lenovo

**У SSH Ubuntu Server**:

```bash
cd ~/final_microsegmentation_work/final_microsegmentation_study
zip -r ~/final_study_results.zip results
```

Потім **на Lenovo у звичайному терміналі**:

```bash
scp -P 2222 ubuntu12@127.0.0.1:/home/ubuntu12/final_study_results.zip ~/Desktop/
scp -P 2222 ubuntu12@127.0.0.1:/home/ubuntu12/final_caldera_training.json ~/Desktop/
scp -P 2222 ubuntu12@127.0.0.1:/home/ubuntu12/final_caldera_modes.json ~/Desktop/
```

Останні два файли існують **тільки після серії B**. Якщо серію B не робила — пропусти ці два `scp`, а не шукай файли, яких немає.

## 6. Що писати в магістерській — тільки після фактичного запуску

**Допустиме твердження для серії A**: «На контрольованій лабораторній топології із шести хостів перевірено п'ять політик на п'яти сценаріях. Результати TCP-проб і лічильники OVS підтвердили/спростували конкретні блокування; вплив на дозволені з'єднання обчислено за незалежною штучною розміткою сценарію». Вставляй тільки фактичні цифри з `summary.csv` та `trials.csv`.

**Допустиме твердження для серії B** (коли є і **Caldera operation reports**, і лічильники OVS): «Агент Sandcat виконав визначену здатність виявлення сервісу T1046, відповідна TCP-спроба була зафіксована OVS; політика мережевої фільтрації відкинула/пропустила її». **Недопустимі твердження**: «Caldera підтвердила lateral movement через SSH/SMB/WinRM», «зупинено ransomware», «показано FPR на реальному корпоративному трафіку» — ці експерименти цього не вимірюють.

### Обмеження, які треба чесно вказати

1. Синтетичні сервіси й відома точка спрацювання не відтворюють компрометацію Windows/Linux чи розгортання ransomware.
2. Граф має лише спостережувані ребра; нові маршрути можуть обходити точну політику.
3. `shared_bottleneck` демонструє компроміс між кількістю правил і впливом на відомі дозволені з'єднання; вибір сценаріїв не є репрезентативною статистичною вибіркою підприємств.
4. Повторення в одній VM не замінюють незалежних випробувань у різних мережах.
5. У серії B взаємодія з Caldera операторська; доказ походження трафіку — збережений звіт Operation і зіставлення часу з даними OVS.

## 7. Типові помилки

| Помилка | Що перевірити |
|---|---|
| `.venv/bin/activate: No such file` | Тут **не потрібне `.venv`**. `python3-networkx` ставимо через `apt` у VM. |
| `ModuleNotFoundError: networkx` | `sudo apt install python3-networkx` і `sudo python3 -c 'import networkx'`. |
| `OVS missing installed DROP flows` | `sudo systemctl status openvswitch-switch`; перевір версію OVS і `sudo ovs-ofctl -O OpenFlow13 dump-flows s1`. |
| `s1 does not exist` | Для серії B спочатку `sudo python3 interactive.py` у терміналі A. |
| `Unable to create interface` або `labm0 already exists` | Старий Mininet ще активний. Заверши його, тоді `sudo mn -c` в ізольованій VM. |
| `Caldera не бачить агентів` | Перевір management `h1 ping -c 1 172.31.250.1` у `mininet>`, сервер, правильний контакт URL, heartbeat, відповідність agent→host. |
| `output directory is non-empty` | Вкажи новий каталог через `--output ~/...` або залиш типовий timestamp-каталог. Не перезаписуй старі результати. |

**Починай із серії A, кроків 1–3.** Перший факт, який варто надіслати для спільної перевірки: вивід `--scenario chain --repeats 1` і вміст створеного `metadata.json`.
