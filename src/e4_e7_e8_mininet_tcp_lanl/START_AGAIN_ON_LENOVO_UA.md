# Експеримент 6 — повне відновлення лабораторії на Lenovo / Ubuntu

## Як читати команди

- **LENOVO** — звичайний термінал Ubuntu, запрошення `lisa@lisa-82L5-00CPMX:~$`. Тут працюють `scp`, VirtualBox, браузер і SSH-тунель.
- **VM** — shell Ubuntu Server, запрошення `ubuntu12@ubuntu12:~$`, відкритий через SSH. Тут працюють Python, Mininet, Docker і Open vSwitch.
- **MININET** — спеціальна консоль `mininet>`, яка з'являється тільки після `sudo python3 interactive.py`. Команди хостів починаються із `h1 ...`, `h2 ...`.
- **CALDERA** — вебсторінка на Lenovo `http://127.0.0.1:8888`, доступна через SSH-тунель.

Не запускай `sudo mn -c` і `experiment_ch4.py`, доки відкрита консоль `mininet>`: очищення видалить активні мережеві вузли та агентів.

## Частина A. Якщо VirtualBox/Ubuntu Server вже встановлені (наш звичайний сценарій)

1. На Lenovo відкрий **VirtualBox**, вибери Ubuntu Server VM, натисни **Start**. Вхід у VM можна залишити відкритим.
2. На Lenovo відкрий **Terminal** і перевір:

```bash
ssh -p 2222 ubuntu12@127.0.0.1
```

3. Якщо працює, вийди з SSH `exit` і перешли ZIP з папки завантажень:

```bash
scp -P 2222 ~/Downloads/experiment6_complete_ch4_dataset_20261103.zip ubuntu12@127.0.0.1:~/
ssh -p 2222 ubuntu12@127.0.0.1
```

4. **У VM** збережи старий проєкт і попередні JSON, якщо вони є:

```bash
cd ~
if [ -d experiment6_mininet_caldera ]; then cp -a experiment6_mininet_caldera "experiment6_backup_$(date +%Y%m%d_%H%M%S)"; fi
unzip -o experiment6_complete_ch4_dataset_20261103.zip
cd ~/experiment6_mininet_caldera
```

`unzip -o` оновлює код, але не видаляє твій `results/`; копія створюється для захисту локальних змін.

5. У VM встанови/перевір залежності (безпечне повторне виконання):

```bash
bash install_ubuntu.sh
python3 preflight.py
python3 -m unittest discover -s tests -v
```

Очікуй `Ran 19 tests ... OK`. Це Python unit-тести, а не 125 мережевих вимірювань.

## Частина B. Якщо створюєш Ubuntu Server VM з нуля

1. Потрібен Oracle VirtualBox та ISO **Ubuntu Server 24.04 LTS amd64**. На Lenovo створи **New** → Linux / Ubuntu (64-bit), дай щонайменше 2 CPU, бажано 4096 MB RAM, віртуальний диск приблизно 35+ GB. Якщо місця мало, перевір вільний диск перед Docker build.
2. **Settings → Network → Adapter 1 → Attached to: NAT → Advanced → Port Forwarding**. Додай правило `Name=SSH`, `Protocol=TCP`, `Host IP=127.0.0.1`, `Host Port=2222`, `Guest IP` залиш порожнім, `Guest Port=22`.
3. Під час установки Ubuntu Server створи користувача `ubuntu12` (як у наших командах); можна вибрати установку OpenSSH Server. Якщо не встановлено, у **консолі VM**, після входу, виконай:

```bash
sudo apt update
sudo apt install -y openssh-server unzip
sudo systemctl enable --now ssh
ip -brief addr
```

4. На **Lenovo** перевір `ssh -p 2222 ubuntu12@127.0.0.1`. Перенеси ZIP, розпакуй його за частиною A.
5. У **VM** виконай `bash install_ubuntu.sh`, `python3 preflight.py`, Python тести.
6. **Caldera необов'язкова для порівняльного експерименту.** Якщо необхідна повна лабораторія Caldera, у VM:

```bash
cd ~/experiment6_mininet_caldera
bash caldera/install_caldera.sh
bash caldera/start_caldera.sh
sudo docker ps
```

Увага: `caldera/start_caldera.sh` видаляє контейнер з ім'ям `microseg-caldera` перед створенням нового. Виконуй його **лише в новій VM без цінного існуючого контейнера**. В існуючій VM користуйся `sudo docker start microseg-caldera`.

## Експеримент 1. Порівняння режимів на п'яти лабораторних графах

**VM:** перед стартом переконайся, що `interactive.py` не запущено і немає `mininet>`.

```bash
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 experiment_ch4.py --repeats 1 --scenario baseline --confirm-isolated
```

Перший тест виконує 5 режимів на одному графі. Якщо проходить:

```bash
sudo python3 experiment_ch4.py --repeats 5 --scenario all --confirm-isolated
```

Це 5 наборів спостережуваних TCP-зв'язків × 5 повторів × 5 режимів = **125 прогонів**. Топологія із шести Mininet-хостів фізично та сама; змінюється логічний граф трафіку. Режими: `none`, `static`, `heuristic`, `graph`, `context`. Для 10 повторів використовуй `--repeats 10` (250 прогонів).

Отримай останні результати:

```bash
LATEST=$(ls -td ~/experiment6_mininet_caldera/results/*_chapter4 | head -1)
echo "$LATEST"
head -10 "$LATEST/summary.csv"
cat "$LATEST/aggregate.csv"
```

Файли: `summary.csv`, `aggregate.csv`, `runs.json`, `experiment_metadata.json`. Надішли мені їх для таблиць магістерської. У цих прогонах сценарні мітки *attack/benign* штучно задані — не плутай їх із detection accuracy справжнього ransomware.

## Експеримент 2. Аналіз готового датасету — без віртуальної мережі

Це окрема, **офлайн** перевірка алгоритмів на реальних записах мережевих потоків. Вона не вимагає Docker, Caldera або sudo. Готовий скрипт: `dataset_experiment.py`.

**А. Перевірити, що код працює, на навчальному (штучному) CSV із архіву:**

```bash
cd ~/experiment6_mininet_caldera
python3 dataset_experiment.py \
  --input datasets/DEMO_not_real_traffic.csv \
  --allowlist datasets/DEMO_allowlist.csv \
  --critical h6 --repeats 5 --keep-pct 100
```

Це **НЕ науковий результат на реальних даних**. Це лише перевірка запуску: очікувані значення для демонстраційного графа — `None 4→4`, `Static 4→1`, `Heuristic 4→0`, `Graph 4→0`, `Context 4→0`.

**Б. На реальному CSV:**

1. Завантаж на Lenovo **офіційний** датасет CIC-IDS2017 від University of New Brunswick: https://www.unb.ca/cic/datasets/ids-2017.html — потрібні CSV із полями `Source IP`, `Destination IP`, `Destination Port`. Датасет містить мережеві потоки й мітки класів активності, але сам по собі **не доводить багатоетапний lateral movement**. Альтернатива — LANL Comprehensive Multi-Source Cyber-Security Events: https://csr.lanl.gov/data/cyber1/ , файл `flows.txt.gz` (великий, понад 1 GB стиснутий). Офіційні дані LANL анонімізують багато портів, через що частину зв'язків неможливо включити в аналіз обраних TCP-портів.
2. Скопіюй **вже завантажений CSV або `.gz`** з Lenovo на VM (приклад):

```bash
scp -P 2222 ~/Downloads/real_flows.csv ubuntu12@127.0.0.1:~/
```

3. У **VM** запусти на перших 200 000 записах, які потрапляють до читання CSV, із 5 випадковими підвибірками спостережуваних ребер:

```bash
cd ~/experiment6_mininet_caldera
python3 dataset_experiment.py --input ~/real_flows.csv --repeats 5 --max-rows 200000 --max-nodes 300
```

Для LANL `flows.txt.gz` використовуй `--format lanl`:

```bash
python3 dataset_experiment.py --input ~/flows.txt.gz --format lanl --repeats 5 --max-rows 200000
```

Якщо є визначений критичний сервер у датасеті, вкажи його через `--critical 'назва/адреса вузла'`. Без цього скрипт вибере вузол з найбільшою сумарною кількістю вхідних спостережень на ризикових портах: це **технічне правило для демонстрації**, а не реальна критичність бізнес-ресурсу.

4. **Якщо маєш незалежно підготовлений allowlist**, файл CSV повинен містити заголовок `src,dst,port`. Передай його через `--allowlist ~/authorized.csv`. Якщо немає, не роби висновків про збереження легітимного трафіку чи FPR — із самих потоків це невідомо.
5. Вивід у `results/dataset_<UTC>/`: `dataset_runs.csv`, `dataset_aggregate.csv`, `dataset_metadata.json`. П'ять повторів — це чутливість до випадкового відбору ребер із **того самого датасету**, а не п'ять незалежних знімків мережі. Шляхи графа на сервісних портах 22/445/5985 — лише потенційна досяжність, не фактичний компроміс.

Якщо всі `paths_before = 0`, це може бути властивістю вибраного фрагмента датасету, а не помилкою коду: у ньому може не бути 2+ послідовних ризикових TCP-зв'язків. Не вигадуй такі зв'язки, а збільш `--max-rows`, зміни обґрунтовано критичний вузол або вибери інший період/датасет.

## Експеримент 3. Caldera T1046 — окремий контрольований тест із реальним агентом

Проводиться лише після завершення експерименту 1, **у власній ізольованій VM**. Сценарій — безпечні TCP service checks (MITRE ATT&CK T1046), а не T1021 remote login і не ransomware.

**VM, звичайний SSH-термінал:**

```bash
cd ~/experiment6_mininet_caldera
sudo docker start microseg-caldera
bash caldera/install_ch4_profiles.sh
```

Остання команда встановлює чотири Caldera adversary profiles та перезапускає контейнер; не видаляє наявну установку. Якщо контейнера немає, дивись частину B.

**VM, SSH-термінал A:**

```bash
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 interactive.py
```

Тепер промпт `mininet>`. Не закривай його до завершення Caldera тесту.

**VM, інший SSH-термінал B:**

```bash
sudo docker cp microseg-caldera:/usr/src/app/plugins/sandcat/payloads/sandcat.go-linux /tmp/sandcat_h1
sudo chmod 755 /tmp/sandcat_h1
```

**Повернись у `mininet>` і запусти агентів окремими групами:**

```text
h1 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h1 -paw exp6-ch4-h1 > /tmp/sandcat_h1.log 2>&1 < /dev/null &'
h2 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h2 -paw exp6-ch4-h2 > /tmp/sandcat_h2.log 2>&1 < /dev/null &'
h3 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h3 -paw exp6-ch4-h3 > /tmp/sandcat_h3.log 2>&1 < /dev/null &'
h4 sh -c 'nohup /tmp/sandcat_h1 -server http://172.31.250.1:8888 -group experiment6-h4 -paw exp6-ch4-h4 > /tmp/sandcat_h4.log 2>&1 < /dev/null &'
```

**Lenovo, новий термінал:** створи SSH-тунель до Caldera (залиш відкритим):

```bash
ssh -N -L 8888:127.0.0.1:8888 -p 2222 ubuntu12@127.0.0.1
```

Веббраузер Lenovo → `http://127.0.0.1:8888` → **Agents**. Переконайся, що агенти h1–h4 активні й мають **різні групи**. Перевір **Adversaries**: профілі з назвою `EXP6 CH4 LAB T1046 ... only`. Кожен профіль містить одну конкретну ability.

**VM, інший SSH-термінал C:**

```bash
cd ~/experiment6_mininet_caldera
sudo python3 observe_ch4.py --mode context --observe-seconds 240 --post-seconds 240 --confirm-isolated
```

Коли побачиш `PRE`, у Caldera **Operations → Create Operation** запусти чотири окремі операції, кожну тільки на відповідній групі з відповідним adversary profile:

- профіль **h1 only** → група `experiment6-h1`, планувальник `atomic`;
- профіль **h2 only** → група `experiment6-h2`, планувальник `atomic`;
- профіль **h3 only** → група `experiment6-h3`, планувальник `atomic`;
- профіль **h4 only** → група `experiment6-h4`, планувальник `atomic` (легітимний контроль).

Після повідомлення `POST` повтори ті самі чотири дії як **нові** operations. Не запускай старий загальний профіль на групі всіх агентів, бо Caldera може виконати його команди з неправильних мережевих вузлів.

Після закінчення вікна `POST` отримаєш `results/chapter4_caldera_<UTC>.json`. Перевір:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep 'actions=drop'
```

І обов'язково експортуй/збережи звіти **Operations** з Caldera. Самі лічильники OVS не доводять, що пакети були породжені Caldera; потрібне зіставлення часу, агента, ability та статусу.

## Як завершити роботу

У `mininet>`: `exit`. Після повернення у звичайний SSH shell: `sudo mn -c`. Якщо Caldera більше не потрібна: `sudo docker stop microseg-caldera`. Термінал SSH-тунелю на Lenovo: `Ctrl+C`. Ubuntu Server VM можна вимкнути `sudo poweroff` або через VirtualBox. Результати `results/` лишаються на диску VM.

## Типові помилки

- `ssh: connect to host 127.0.0.1 port 2222: Connection refused` — VM вимкнена, NAT port forwarding не налаштований або `ssh` у VM не працює.
- `No such file or directory` на `scp` — перевір точну назву ZIP у Downloads: `ls ~/Downloads/*.zip`.
- `Unable to derive default datapath ID` — потрібен оновлений `lab_topo.py` з `sm = self.addSwitch('sm', dpid='0000000000000002')`.
- `s1 missing` — запусти `interactive.py` перед `observe_ch4.py`.
- `NO BLOCK RULES` у Caldera тесті — abilities не виконалися в першому PRE-вікні або не дійшли до потрібного вузла.
- `0 paths` у dataset mode — перевір критичний вузол, вхідні колонки, ризикові порти й обмеження читання, не підробляй дані.
- `Caldera page not opening` — перевір `sudo docker ps`, SSH-тунель і `sudo docker logs microseg-caldera --tail 30`.
- `python: ModuleNotFoundError: networkx` — у VM виконай `sudo apt install -y python3-networkx`.

**Захист секретів:** не публікуй паролі Caldera, токени агентів і повні експорти конфігурації. У звіти не включай секрети. Зміни паролі Caldera, якщо вони вже були розкриті.
