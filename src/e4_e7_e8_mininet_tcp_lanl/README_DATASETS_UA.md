# Experiment 6 — Тестування на трьох датасетах

## Важливо

Це офлайн-моделювання застосування мережевих політик до графа, відновленого із записів потоків. Скрипт НЕ запускає ransomware, НЕ впроваджує правила у реальну мережу, і НЕ використовує колонки attack labels як еталон для TP/FP. Кожен повтор — випадкова підвибірка спостережених ребер тієї самої вибірки, а не незалежне повторення атаки.

Запускайте команди в Ubuntu Server або Ubuntu Lenovo у папці проєкту; Docker/Mininet для цього етапу не потрібні. Встановіть `python3 -m pip install networkx` за потреби (або використовуйте попередній install_ubuntu.sh).

## 1. CIC-IDS2017 — розмічені потоки

Офіційно: https://www.unb.ca/cic/datasets/ids-2017.html (Download this dataset). Форма завантаження може бути тимчасово недоступна. Якщо так, неофіційна копія є на https://huggingface.co/datasets/c01dsnap/CIC-IDS2017/tree/main — перевіряйте джерело й використовуйте її лише як резервний варіант.

Виберіть файл із СИРЦЕВИМИ колонками `Source IP`, `Destination IP`, `Destination Port`, наприклад `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` або `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`. Зазвичай це `GeneratedLabelledFlows/TrafficLabelling`, а не `MachineLearningCSV`, який може не містити IP.

Якщо файл завантажено на Lenovo у Downloads, скопіюйте у VM (виконати на Lenovo):

```
scp -P 2222 ~/Downloads/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv ubuntu12@127.0.0.1:~/
```

На Ubuntu Server:

```
cd ~/experiment6_mininet_caldera
head -n 1 ~/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
python3 dataset_experiment.py --input ~/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv --max-rows 100000 --max-nodes 100 --repeats 5 --keep-pct 90
```

Якщо обраний `critical` не має кількох кроків попередників на портах 22/445/5985, результат `paths_before = 0`. Це властивість обраної підмножини даних/критерію, а не автоматично помилка коду; доберіть інший файл/часовий інтервал/вузол за прозорим правилом.

## 2. LANL 2015 — корпоративні потоки + red team

Офіційно https://csr.lanl.gov/data/cyber1/ . Сторінка запитує e-mail та призначення використання. Для дослідження мережевих шляхів потрібний `flows.txt.gz` (приблизно 1.1 ГБ стиснений). Файл `redteam.txt.gz` малий, але ці події стосуються аутентифікації, а не є позначками для кожного flow. Файли можуть бути доступні після заповнення форми.

Скопіюйте `flows.txt.gz` у VM (або запускайте аналізатор на Lenovo):

```
cd ~/experiment6_mininet_caldera
python3 dataset_experiment.py --input ~/flows.txt.gz --format lanl --max-rows 200000 --max-nodes 100 --repeats 5 --keep-pct 90
```

Скрипт читає gzip потоком без повної розпаковки. Враховуйте, що LANL анонімізує багато портів: для 22/445/5985 може бути недостатньо записів. Частина ребер не відображатиметься.

## 3. LANL 2017 — корпоративні потоки по днях

Офіційна сторінка: https://csr.lanl.gov/data/2017/ . Виберіть один `netflow_day-XX.bz2`; не завантажуйте всі 90 днів на малопотужний ноутбук. Офіційна сторінка надає приклади команд завантаження й може вимагати e-mail.

У VM із файлом `netflow_day-02.bz2`:

```
cd ~/experiment6_mininet_caldera
python3 dataset_experiment.py --input ~/netflow_day-02.bz2 --format lanl2017 --max-rows 200000 --max-nodes 100 --repeats 5 --keep-pct 90
```

Цей режим читає файл із 11 полями без заголовка, аналізує лише `Protocol=6` TCP і дійсні числові `DstPort`; анонімізовані `PortXXXX` ігноруються.

## Результати

Скрипт друкує `RESULTS: .../results/dataset_YYYYMMDD...`. В ній файли `dataset_runs.csv`, `dataset_aggregate.csv`, `dataset_metadata.json`. Порівнюйте 5 режимів за `paths_after`, `blocked_flow_count` і `path_reduction_pct`. Без надійного незалежного allowlist **не можна оцінити збереження легітимного трафіку або FP**. Не називайте `paths_before` підтвердженими шляхами lateral movement.

Обов’язково фіксуйте для розділу 4 джерело, назву файлу, кількість рядків, фільтри, обраний critical, seed та обмеження графа.
