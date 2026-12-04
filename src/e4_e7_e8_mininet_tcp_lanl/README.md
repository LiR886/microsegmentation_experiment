**ОНОВЛЕННЯ РОЗДІЛУ 4:** почни з `UPGRADE_CH4_UA.md` — там серія 5 графів × 5–10 повторів та інструкція Caldera T1046.

# Experiment 6: одна Ubuntu VM + 6 Mininet-хостів + OVS + Caldera (етап 2)

**Що це:** новий, окремий проєкт. Архів `experiment6_attck_graph_microseg.zip` зі старим backend `windows` не змінюється. Ця версія використовує **реальні TCP-з'єднання в Linux network namespaces** і реальні OpenFlow DROP-правила OVS; протоколи SSH/SMB/WinRM **не реалізуються** TCP-заглушками. Caldera (пізніший етап) може ініціювати T1046 network service discovery через Linux Sandcat. Встановлення на твоїй VM і Docker-збірку ще треба перевірити — архів не є вже запущеним на твоєму ПК.

## 0. Перед початком

- Основна Ubuntu: 12 GB RAM. **Вимкни обидві Windows VM та Lab-Caldera**.
- Тільки `Lab-Ubuntu` (Ubuntu 24.04.5 VM), 3–4 GB RAM, 2 vCPU; для побудови Caldera можна тимчасово дати 5 GB, якщо дозволяє основний ПК.
- Систему було перевірено на Mininet (`0% dropped` у pingall), однак **нові скрипти потребують першого живого прогону на твоїй VM**.
- Запускай проєкт лише у власній ізольованій лабораторії. Mininet **не повинен** мати uplink до фізичної мережі. Ми не додаємо `enp0s3`, `enp0s8` або `enp0s9` до OVS.
- Мінімум вільного місця для Mininet: кілька GB. Caldera Docker build може вимагати багато додаткових GB і CPU/RAM; перевір `df -h` до побудови.

## 1. Перенеси архів на Ubuntu VM

**На основному комп'ютері Ubuntu**, де лежить завантажений ZIP:

```bash
scp -P 2222 ~/Downloads/experiment6_mininet_caldera.zip ubuntu12@127.0.0.1:~
ssh -p 2222 ubuntu12@127.0.0.1
```

**У SSH-терміналі Lab-Ubuntu:**

```bash
cd ~
unzip -o experiment6_mininet_caldera.zip
cd experiment6_mininet_caldera
bash install_ubuntu.sh
python3 -m unittest discover -s tests -v
sudo mn -c
```

## 2. Один повний експеримент (поки БЕЗ Caldera)

**У SSH Lab-Ubuntu:**

```bash
cd ~/experiment6_mininet_caldera
sudo python3 experiment.py --mode all --repeats 1 --confirm-isolated
```

Очікування: 5 рядків `none`, `static`, `heuristic`, `graph`, `context` із TP/FP/TN/FN. Програма створює 6 вузлів `h1..h6`, дві окремі віртуальні мережі (data 10.77.0.0/24 і management 172.31.250.0/24), підіймає TCP-сокети на портах 22/445/5985/8080, перевіряє доступність, читає SYN/SYN-ACK лічильники OVS, застосовує політики та повторно перевіряє доступність.

Після прогону збережуться файли:

- `results/<UTC>_mininet/summary.csv`: TP, FP, TN, FN, TPR, FPR, мс застосування правил.
- `results/<UTC>_mininet/flows.csv`: покроково кожен TCP probe, pre/post OVS counters, чи було заблоковано.
- `results/<UTC>_mininet/runs.json`: графові шляхи ризику і рішення.
- `results/<UTC>_mininet/ovs_s1_final.txt`: фінальний дамп правил OpenFlow.

Рекомендований наступний прогін:

```bash
sudo python3 experiment.py --mode all --repeats 5 --confirm-isolated
```

**Наукова інтерпретація:** TP/FP/TN/FN тут відносно **заздалегідь розміченого сценарію з 7 проб**, а не реальних подій ransomware. Цей тест підтверджує механізм мікросегментації й контрольовані сценарії мережевої досяжності, а не точність ML-детектора на відкритих даних. `policy_ms` — лише час надсилання правил через ovs-ofctl, не час виявлення загрози від моменту компрометації.

## 3. Архітектура

```
Lab-Ubuntu VM (єдина VM)
  [h1..h6] network namespaces
        eth0 10.77.0.x/24 ---> s1 OVS DATA (OpenFlow13)
        eth1 172.31.250.x/24 ---> sm OVS MGMT ---> labm0 172.31.250.1 (root namespace)
  graph policy -> controls ONLY s1
  Caldera Docker --network host -> listens 0.0.0.0:8888 on VM, reached from hX via mgmt
  Host desktop browser -> SSH -L 8888 ... -> Caldera GUI
```

MGMT і DATA фізично різні **OVS-комутатори**, а не просто VLAN. DROP-правила й телеметрія торкаються лише `s1`, не `sm`. Mininet-хости не мають default gateway для зовнішнього інтернету. Root-namespace VM може виходити в інтернет для встановлення пакетів, використовуючи VirtualBox NAT; root-NAT uplink **не підключається** до жодного OVS-моста.

## 4. Окремий інтерактивний режим (Caldera буде згодом)

**SSH термінал A у Lab-Ubuntu:**

```bash
cd ~/experiment6_mininet_caldera
sudo mn -c
sudo python3 interactive.py
```

Коли з'явиться `mininet>`:

```text
h1 python3 /home/ubuntu12/experiment6_mininet_caldera/probe.py 10.77.0.2 22
h1 ping -c 1 172.31.250.1
```

Очікування: `OPEN` і `ping` до management gateway. Залиш `mininet>` відкритим.

**SSH термінал B у Lab-Ubuntu** під час роботи A:

```bash
cd ~/experiment6_mininet_caldera
sudo python3 observe.py --mode context --observe-seconds 45 --post-seconds 30 --confirm-isolated
```

Під час першого вікна виконай контрольовані TCP спроби з h1/h2/h3 (або з Caldera Linux Sandcat після налаштування). Після повідомлення `Installed ... rules` повтори ті самі операції. JSON запишеться в `results/caldera_live_*.json`. Перевір OVS drop лічильники:

```bash
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
```

> `observe.py` очищає попередні правила на **s1**. Не запускай одночасно `experiment.py` та `interactive.py` — обидва керують тими самими мостами.

## 5. Підключення Caldera (окремий, ресурсомісткий етап)

Офіційний реліз Caldera **5.3.0**; репозиторій `apache/caldera`. Ми використовуємо тільки власні обмежені abilities з пакета, не довільні stockpile operations. Встанови Docker лише у `Lab-Ubuntu` (**не** в Mininet namespace):

```bash
cd ~/experiment6_mininet_caldera
bash caldera/install_caldera.sh
bash caldera/start_caldera.sh
sudo docker logs -f microseg-caldera
```

`install_caldera.sh` завантажує офіційний реліз із submodules, копіює abilities і робить Docker build `VARIANT=slim`. Це **може вимагати значно більше RAM/диску** на етапі збірки, ніж сам Mininet. Якщо комп'ютер перевантажується, **зупини Docker build** і продовжуй повністю робочий незалежний Mininet-експеримент (розділ 2). Не вимикай swap для прискорення.

Caldera на localhost:8888 всередині VM, доступ із браузера на **основному комп'ютері** через окреме SSH з'єднання:

```bash
ssh -L 8888:127.0.0.1:8888 -p 2222 ubuntu12@127.0.0.1
```

У браузері основного ПК відкрий `http://127.0.0.1:8888`. Пароль для Caldera буде у `~/caldera-lab-5.3.0/conf/local.yml` або залежно від конфігурації релізу — всередині контейнера. **Не публікуй цей пароль** і не відкривай TCP 8888 в інтернет. Caldera отримує beacon із namespace до `http://172.31.250.1:8888` через `sm`.

### Sandcat Linux на Mininet-хостах

1. Тримай `interactive.py` активним у терміналі A.
2. GUI Caldera → **Agents → Deploy an agent → Sandcat → Linux**. Встанови agent contact URL **`http://172.31.250.1:8888`** (не `127.0.0.1`: усередині namespace він означає власний loopback).
3. Виконай **генеровану саме Caldera UI Linux команду** окремо у консолі `mininet>` на h1, після чого для h2, h3, h4. Приклади шляхів виконання: `h1 sh -c '...'`, однак вставляй **точний** рядок з UI і його коректно екрановані аргументи; не використовуй команду іншого стенда. Sandcat — справжній агент виконання команд: запускай тільки в цій VM.
4. У GUI підтвердь heartbeat; розділи агентів на групи `microseg-h1`, `microseg-h2`, `microseg-h3`, `microseg-h4` (фільтр GUI/конфігурація агента залежить від релізу).
5. Пакет має 3 safe T1046 abilities: `h1→h2:22`, `h2→h3:445`, `h3→h6:5985` і 1 benign ability `h4→h2:22`. **Запускай кожну на відповідному агенті/групі**, а не всі abilities на всіх агентах.
6. Під час роботи `observe.py` виконай операції в першому 45-секундному інтервалі, потім повтори у другому. При швидкому хронометражі Caldera workflow може не встигнути: можна встановити `--observe-seconds 120 --post-seconds 120`.

Один файл `caldera/adversaries/lab_t1046_chain.yml` допомагає зібрати профіль, але не запускай цей профіль автоматично на всіх агентів: у кожного ability заданий конкретний source namespace. Перевір, чи Caldera імпортувала abilities, перш ніж запускати.

### Важливе обмеження

`TCP до 445` ≠ автентифікований SMB remote service. `TCP до 5985` ≠ WinRM. `TCP до 22` ≠ SSH login. **Ці abilities тільки T1046; не називай їх T1021.002/T1021.004**. Реальні сервісні протоколи можна додати окремим етапом через OpenSSH/Samba та їхні протокольні клієнти.

## 6. Налагодження

```bash
free -h
df -h
sudo ovs-vsctl show
sudo ovs-ofctl -O OpenFlow13 dump-flows s1
sudo docker ps -a
sudo docker logs --tail 70 microseg-caldera
```

- `tcp_flags` unsupported: надішли повне повідомлення `ovs-ofctl`; не ігноруй або не підмінюй SYN-лічильники довільним TCP-трафіком.
- `s1 does not exist`: запусти `interactive.py` у терміналі A або `experiment.py` окремо.
- `connection refused` до Caldera: перевір `sudo docker logs`, `curl -I http://172.31.250.1:8888` у Mininet; контейнер має бути `--network host`.
- `labm0 already exists`: заверши старий `interactive.py`, далі `sudo mn -c`; видалення інтерфейсу: `sudo ip link del labm0` **лише** в ізольованій Lab-Ubuntu.
- Caldera падає через RAM: зупини `sudo docker stop microseg-caldera` і виконуй розділ 2 без Caldera.
- Після завершення інтерактивної роботи `exit` у Mininet і переконайся, що `labm0` видалено.

## 7. Що НЕ доведено

- Жодна емуляція тут не містить ransomware, експлуатації вразливостей, credential theft чи реального WinRM/PsExec. Немає Sysmon або реального Windows lateral movement.
- Unit-тести та локальна перевірка коду не підтверджують успішний Docker build у твоїй VM.
- Вимірюється контрольована доступність між вузлами й OpenFlow telemetry, не загальна здатність відрізняти атаки від адміністрування на довільних даних.
- Caldera Server та Sandcat — **опціональна інтеграція**, яку слід перевірити на твоїй VM після успішного основного експерименту. Шлях management окремий від data, але Docker UI на порту 8888 у VM має бути доступний лише довіреному лабораторному середовищу.

## Джерела

- [Apache Caldera releases](https://github.com/apache/caldera/releases) (пінована 5.3.0).
- [Caldera documentation](https://caldera.readthedocs.io/en/latest/) — Agents, Abilities, Adversaries, Operations.
- [Stockpile abilities](https://github.com/mitre/stockpile) — YAML structure.

## 8. Повторюваність і статистика

На Ubuntu VM виконай **перед** тестом:

```bash
python3 preflight.py
```

Після повторюваного прогону (`--repeats 5`) обчисли описові середні та стандартне відхилення:

```bash
python3 analyze_results.py results/НАЗВА_КАТАЛОГУ/summary.csv
```

Файл `aggregate.json` міститиме mean, stdev та n для кожного режиму. Це лише **описова статистика** на фіксованому сценарії; повтори не є незалежною репрезентативною вибіркою реальних атак.
