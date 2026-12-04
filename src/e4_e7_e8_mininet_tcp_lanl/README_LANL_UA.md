# Experiment 6 — LANL 2015 + OpenFlow/Mininet

Це **відтворюваний дослідницький код**, не заявка, що 1,1 ГБ LANL flows вже оброблено або що відбувся реальний OVS запуск на машині користувача.

## Що нового

- `lanl_pipeline.py`: читає `flows.txt.gz` потоково (без повного розпакування), зчитує `redteam.txt.gz`, формує часові графи і **п'ять політик**: `none`, `static`, `heuristic`, `graph`, `context`.
- Алерт задається **першою розміченою подією red team**. Це `oracle-known alert`, а не детектор. Перша подія виключена з оцінки майбутніх подій.
- Вузли-цілі вибираються **з попередніх потоків** за вхідною активністю і досяжністю, а не за майбутніми мітками. Це *кандидати критичності*, а не підтверджені важливі активи.
- Граф формується з TCP-мережевих потоків (хости — вершини, спрямовані спостережувані з'єднання — ребра). Вимірюються **короткі потенційні шляхи** до вибраних вузлів, а не доведене горизонтальне переміщення.
- `lanl_mininet_replay.py`: бере обраний із LANL шлях, відображає до 6 анонімізованих вузлів на хости Mininet і **на справжньому OVS** перевіряє відповідні синтетичні TCP-сервіси; звіт містить DROP counters. **Це НЕ відтворення реальних пакетів LANL або експлуатація вразливостей.**

## 1. Отримати LANL

Офіційний опис та джерело: https://csr.lanl.gov/data/cyber1/

Потрібні **два** файли, не всі 12 ГБ архівів:

- `redteam.txt.gz` — ~4,85 КБ, підтверджені події аутентифікації red team.
- `flows.txt.gz` — ~1,08 ГБ, мережеві потоки.

Офіційна сторінка LANL може вимагати заповнення короткої форми. Дзеркало оригінальних файлів (заявлена авторами копії тотожність оригіналу): https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/tree/main/lanl-2015

На **Lenovo Ubuntu**, у звичайному терміналі (НЕ SSH):

```bash
mkdir -p ~/lanl-data
cd ~/lanl-data
curl -L -C - -o redteam.txt.gz 'https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/main/lanl-2015/redteam.txt.gz'
curl -L -C - -o flows.txt.gz 'https://huggingface.co/datasets/Taqui/lanl-cyber-datasets/resolve/main/lanl-2015/flows.txt.gz'
gzip -t redteam.txt.gz
gzip -t flows.txt.gz
ls -lh *.gz
```

Це завантаження з інтернету на Lenovo, може вимагати достатньо місця. Якщо `curl` поверне HTML замість даних, натиснути Download на сторінці Hugging Face й покласти файли у `~/lanl-data/`.

## 2. Python середовище на Lenovo

Завантажити та розпакувати ZIP у `~/Downloads/`:

```bash
cd ~/Downloads
unzip experiment6_lanl_ovs_20261103.zip
cd experiment6_mininet_caldera
sudo apt update
sudo apt install -y python3-venv
python3 -m venv .venv
source .venv/bin/activate
pip install networkx
python3 -m unittest discover -s tests -v
```

Якщо старий проєкт існує, не розпаковувати архів поверх нього без резервної копії.

## 3. Реальний LANL аналіз (запускати на Lenovo)

```bash
cd ~/Downloads/experiment6_mininet_caldera
source .venv/bin/activate
python3 lanl_pipeline.py \
  --redteam ~/lanl-data/redteam.txt.gz \
  --flows ~/lanl-data/flows.txt.gz \
  --hours 6 --window 30 --lookback 60 \
  --targets 3 --max-hops 3 \
  --output results_lanl_6h
```

Якщо отримано `Memory guard`, зменшити `--hours 3` (НЕ обирати випадкові рядки без пояснення). Можна збільшити `--max-rows 2500000`, якщо вистачає RAM. Не розпаковувати весь `flows.txt.gz`.

Результат:

- `results_lanl_6h/windows.csv`: результати кожного 30-хвилинного тестового вікна.
- `results_lanl_6h/summary.csv`: п'ять режимів, кількість потенційних шляхів, частка заблокованих записів.
- `results_lanl_6h/metadata.json`: час алерту, джерело, цілі та обмеження.
- `results_lanl_6h/policies.json`: реальні обрані пари для блокування та приклади шляхів.
- `results_lanl_6h/mininet_replay_manifest.json`: з'явиться **лише якщо** знайдено реальний спостережуваний шлях і правило Graph у навчальному вікні. Якщо його немає, НЕ вигадувати шлях: переглянути `metadata.json`, збільшити часовий горизонт до `--hours 12` або обрати іншу явно обґрунтовану ціль.

Для перевірки стійкості можна повторити з `--window 15`, `--window 60`, `--lookback 120`. Це **різні часові агрегації**, не статистично незалежні атаки.

## 4. Реальний Open vSwitch у Ubuntu Server VM

Виконувати лише після створення `mininet_replay_manifest.json`, **після завершення `interactive.py`**. Mininet і Docker/Caldera не потрібні для попереднього офлайн-аналізу.

На **Lenovo** (тут `lisa@...`), перенести архів і manifest у вже створену VM:

```bash
scp -P 2222 ~/Downloads/experiment6_lanl_ovs_20261103.zip ubuntu12@127.0.0.1:~
scp -P 2222 ~/Downloads/experiment6_mininet_caldera/results_lanl_6h/mininet_replay_manifest.json ubuntu12@127.0.0.1:~
ssh -p 2222 ubuntu12@127.0.0.1
```

У **Ubuntu Server** (запрошення `ubuntu12@...`):

```bash
cd ~
unzip -o experiment6_lanl_ovs_20261103.zip
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 lanl_mininet_replay.py \
  --manifest ~/mininet_replay_manifest.json \
  --output ~/lanl_ovs_replay_result.json \
  --confirm-isolated
cat ~/lanl_ovs_replay_result.json
```

**Важливо:** якщо проєкт уже лежить у `~/experiment6_mininet_caldera`, перед розпакуванням зробити резервну копію файлів і папки `results`. Щоб не перезаписувати нічого, можна розпакувати у `~/lanl_new` з кореня архіву, а потім перейти в `~/lanl_new/experiment6_mininet_caldera`.

У `lanl_ovs_replay_result.json` будуть фактичні TCP `OPEN`/`BLOCKED` до й після політики, лічильники OpenFlow та відповідність ідентифікаторів LANL до шести тестових хостів. Порти `22/445/5985/8080` у цьому тесті — **штучні TCP-сервіси**, вони не є оригінальними анонімізованими портами LANL.

## 5. Як інтерпретувати результати

- `redteam.txt.gz` — мітки підтверджених подій **аутентифікації**, НЕ мітки усіх потоків у `flows.txt.gz`.
- `graph` і `context` отримують лише потоки **раніше моменту рішення**. Дивитися майбутні дані їм заборонено.
- `heuristic` має **заздалегідь відомий** перший скомпрометований хост (oracle-alert); цей експеримент оцінює реагування *після виявлення*, а не якість виявлення.
- Блокування записів, не пов'язаних з red team, не слід називати доведеним false positive: вони НЕ розмічені як дозволені бізнес-з'єднання.
- Кількість шляхів у часовому графі — метрика структурної досяжності за спостережуваними зв'язками, а не доказ фактичного Lateral Movement по цій послідовності.
- Можливе застосування правил з минулого графа до наступних потоків — **контрфактична оцінка**; тільки Mininet/OVS показує фізичну дію на тестові TCP-пакети.
- Реальний ransomware або T1021 не запускається.

Рекомендоване цитування джерела: Alexander D. Kent (2015), *Comprehensive, Multi-Source Cyber-Security Events*, Los Alamos National Laboratory, DOI: 10.17021/1179829.
