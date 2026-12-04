# Experiment 6 / Розділ 4 — інструкція (оновлення 2026-11-02)

**ВАЖЛИВО**: цей набір — новий код на основі нашого проєкту з 6 Mininet Linux-хостів, OVS, Caldera 5.3.0. Локально перевірено 13 Python unit-тестів. Реальних вимірювань на твоєму Lenovo/Ubuntu VM тут ще НЕ проводили. Не вигадуй числа для магістерської. Усі мережеві дії тільки у власній ізольованій VM.

## 0. Перенесення та оновлення файлів

На **Lenovo, звичайний термінал, не SSH** (якщо ZIP у Downloads):

```bash
scp -P 2222 ~/Downloads/experiment6_chapter4_updated.zip ubuntu12@127.0.0.1:~
ssh -p 2222 ubuntu12@127.0.0.1
```

На **Ubuntu Server через SSH**:

```bash
cd ~
unzip -o experiment6_chapter4_updated.zip
cd ~/experiment6_mininet_caldera
python3 -m unittest discover -s tests -v
```

Архів містить папку `experiment6_mininet_caldera` і додає нові скрипти. Старі експериментальні JSON у `results/` НЕ видаляй. В архіві виправлено відомий Mininet `sm` datapath ID (`dpid=...`).

## 1. Порівняльні повтори: без Caldera

**Не запускати разом із `interactive.py` або `observe.py`!** Якщо Mininet із попереднього запуску завершений, тільки тепер:

```bash
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 experiment_ch4.py --repeats 1 --scenario baseline --confirm-isolated
```

Це маленька перевірка: 1 сценарій × 5 режимів. Якщо вона успішна, запусти повну серію:

```bash
sudo python3 experiment_ch4.py --repeats 5 --scenario all --confirm-isolated
```

**Що буде виконано:** 5 різних графів спостережуваних зв'язків × 5 повторів кожного × 5 режимів (`none`, `static`, `heuristic`, `graph`, `context`) = 125 окремих режимних прогонів (25 на режим). Початкова фізична Mininet топологія залишається однаковою (6 хостів), змінюється **логічний граф трафіку / набір перевірюваних з'єднань**. Порядок сценаріїв і режимів псевдовипадково перемішується із збереженим seed. Перед КОЖНИМ прогоном `reset_monitor()` видаляє попередні OpenFlow-правила `s1`, після чого виконується pre-probe, вибір політики, застосування DROP, post-probe. Незалежні `attack/benign` мітки використовуються лише для оцінювання, не для вибору політики.

Для 10 повторів замість 5:

```bash
sudo python3 experiment_ch4.py --repeats 10 --scenario all --confirm-isolated
```

**Результати** у `results/<UTC>_chapter4/`:

- `summary.csv`: кожен прогін; `paths_before`, `paths_after`, `paths_removed`, `path_reduction_pct`, TP/FP/TN/FN, TPR/FPR, частка збережених дозволених з'єднань, `policy_ms`.
- `aggregate.csv`: середнє, стандартне відхилення, `n` для кожного сценарію×режиму, плюс зведення `ALL_SCENARIOS`.
- `runs.json`: детальні обчислені шляхи, телеметрія, OVS DROP-правила і результати TCP-з'єднань.
- `experiment_metadata.json`: точні визначення метрик та обмеження їх інтерпретації.

Знайти останню папку:

```bash
ls -td ~/experiment6_mininet_caldera/results/*_chapter4 | head -1
```

Подивитися таблицю:

```bash
LATEST=$(ls -td ~/experiment6_mininet_caldera/results/*_chapter4 | head -1)
column -s, -t "$LATEST/summary.csv" | less -S
cat "$LATEST/aggregate.csv"
```

Збережи `summary.csv`, `aggregate.csv`, `runs.json` та 2–3 скріншоти. Передай мені ці дані для підготовки реальних таблиць розділу 4.

**Визначення шляхів**: орієнтовані прості шляхи до h6 довжиною ≥2 ребра, що складаються з фактично доступних TCP-зв'язків на портах 22,445,5985. Дозволений порт 8080 не входить до *графа ризикових сервісів*, тому метрика не означає повної недосяжності h6 на будь-якому порту. Залишковий ризиковий шлях ≠ доказ компрометації. `policy_ms` вимірює час установлення OVS правил, не час детектування зараження. Значення TP/FP стосуються міток наших лабораторних TCP-потоків, не реального ransomware.

## 2. Caldera 5.3: контрольований T1046, тільки ПІСЛЯ порівняння

Скрипт `experiment_ch4.py` сам запускає/завершує Mininet. Переконайся, що він **закінчився**, перш ніж запускати інтерактивну мережу.

У **звичайному SSH-терміналі VM**:

```bash
cd ~/experiment6_mininet_caldera
sudo docker start microseg-caldera
bash caldera/install_ch4_profiles.sh
```

Остання команда копіює наші вже створені T1046 abilities і 4 одноцільові adversary profiles у запущений контейнер та перезапускає його, без перебудови Docker image.

**Термінал A (SSH до VM)**:

```bash
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 interactive.py
```

Залиш `mininet>` відкритим. Якщо попередні Sandcat процеси померли після виходу з Mininet, запусти нові агенти (у **Mininet CLI**, не в shell Ubuntu):

```text
h1 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h1 -paw exp6-ch4-h1 > /tmp/sandcat_h1.log 2>&1 < /dev/null &'
h2 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h2 -paw exp6-ch4-h2 > /tmp/sandcat_h2.log 2>&1 < /dev/null &'
h3 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h3 -paw exp6-ch4-h3 > /tmp/sandcat_h3.log 2>&1 < /dev/null &'
h4 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h4 -paw exp6-ch4-h4 > /tmp/sandcat_h4.log 2>&1 < /dev/null &'
```

Якщо `/tmp/sandcat_h1` відсутній, у **окремому SSH shell** VM:

```bash
sudo docker cp microseg-caldera:/usr/src/app/plugins/sandcat/payloads/sandcat.go-linux /tmp/sandcat_h1
sudo chmod 755 /tmp/sandcat_h1
```

Перевір у Mininet:

```text
h1 tail -10 /tmp/sandcat_h1.log
h2 tail -10 /tmp/sandcat_h2.log
h3 tail -10 /tmp/sandcat_h3.log
```

Якщо Sandcat не розуміє `-paw` чи `-group` у конкретній збірці — НЕ змінюй їх навмання, надішли лог. Розділи лише активні агенти на групи в Caldera UI (редагування agent group), якщо групи не ті. Мережеві вузли h1...h6 — Linux network namespaces в одній VM, не незалежні ізольовані ОС.

**На Lenovo — окремий звичайний термінал** для браузерного SSH-тунелю:

```bash
ssh -N -L 8888:127.0.0.1:8888 -p 2222 ubuntu12@127.0.0.1
```

Браузер Lenovo: http://127.0.0.1:8888 → Caldera → Agents. Переконайся, що є чотири **активні**, різні agent `paw` і групи `experiment6-h1` ... `experiment6-h4`.

Caldera → **Adversaries**: перевір чотири профілі з початком імені `EXP6 CH4 LAB T1046`. Кожен містить **лише одну** ability.

- `EXP6 CH4 LAB T1046 h1 only` → **тільки** група `experiment6-h1`.
- `EXP6 CH4 LAB T1046 h2 only` → **тільки** група `experiment6-h2`.
- `EXP6 CH4 LAB T1046 h3 only` → **тільки** група `experiment6-h3`.
- Додаткова легітимна перевірка `EXP6 CH4 LAB T1046 h4 only` → **тільки** `experiment6-h4`.

**Не запускай старий профіль `LAB Network Service Discovery chain` на групі всіх агентів.** Caldera planner посилає застосовні abilities кожному агенту групи; без обмеження груп він запустить ті самі команди з неправильних вихідних вузлів.

**Термінал B (SSH до VM)**, поки працюють Mininet та агенти:

```bash
cd ~/experiment6_mininet_caldera
sudo python3 observe_ch4.py --mode context --observe-seconds 240 --post-seconds 240 --confirm-isolated
```

Після напису `PRE`: у Caldera **Operations** створюй чотири окремі operations (профіль та його цільова група) зі стартом у межах першого 240-секундного вікна. Перевір у Caldera, що кожна ability отримала статус виконання, а не просто перебувала у черзі. Після напису `POST`: знову запусти нові чотири operations із тими самими профілями/групами. Caldera може показати невдалий Python socket connect для заблокованих ребер — це очікуваний результат блокування, а не збій установки агента.

Після вікна `POST`, `observe_ch4.py` збереже `results/chapter4_caldera_<UTC>.json` із `selected_block_rules`, ризиковими шляхами до/після вибору політики та **дельтами лічильників DROP** OpenFlow. Для доведення **походження** мережевого трафіку саме від Caldera, а не тільки від `probe.py`, в Operations **скачай звіти операцій (JSON) і логи подій**, щоб зафіксувати ім'я ability, agent paw, результат виконання, час і ідентифікатор операції. Співстав ці дані з `chapter4_caldera_*.json` і скріншотом OVS:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep 'actions=drop'
```

**Обережно:** режим Caldera тут перевіряє T1046 network service discovery: Sandcat запускає наш TCP service check у своєму Mininet namespace. Це реальне виконання ability агентом, але **не** T1021 віддалений вхід і **не** ransomware. Шифрування файлів або необмежені attack chains не потрібні.

## 3. Що надсилати для переписування розділу 4

1. `summary.csv` і `aggregate.csv` із першої повної серії.
2. `runs.json` (якщо є питання про конкретні шляхи або FP).
3. `chapter4_caldera_<UTC>.json`, а також експорт Operations із Caldera.
4. Скріншоти `ovs-ofctl ... actions=drop`, списку агентів, та links/outputs операцій.

Ці файли дозволять написати підрозділ **«Результати» з реальними числами та таблицями**. Не змішуй розраховані сценарні ground-truth метрики з accuracy детектора реального ransomware.
