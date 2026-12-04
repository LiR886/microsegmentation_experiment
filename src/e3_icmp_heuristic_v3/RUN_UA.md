# Запуск Experiment v3 на Ubuntu 26.04

Збережи успішний v2.2 без змін; v3 розпаковуй в окрему папку.

## 1. Розпакування

Якщо ZIP лежить у Downloads:

```bash
cd ~/Desktop
unzip ~/Downloads/microsegmentation_experiment_v3.zip
cd microsegmentation_experiment_v3
```

Якщо файл лежить на Робочому столі — використовуй фактичний шлях до ZIP.

## 2. Тести без запуску мережі

```bash
python3 -m unittest discover -s tests -v
```

Очікується 10 пройдених тестів. Вони перевіряють код, а не реальну передачу пакетів.

## 3. Перше реальне вимірювання

```bash
sudo mn -c
sudo python3 experiment.py --repeats 1
```

Перш ніж викликати `mn -c`, закрий усі інші сесії Mininet: ця команда прибирає їхню мережеву конфігурацію.

Тут буде 12 випадків: 4 сценарії × 3 режими.

## 4. Якщо все завершилося без помилок

```bash
sudo python3 experiment.py --repeats 5
```

Це дасть по п'ять повторів для кожного випадку, загалом 60 вимірювань.

## 5. Дивимося результат

```bash
cd ~/Desktop/microsegmentation_experiment_v3
LATEST=$(ls -td results/*/ | head -n 1)
cat "${LATEST}detection_quality.json"
head -n 15 "${LATEST}summary.csv"
```

За бажанням будуємо графік фактично виміряної прямої ICMP-доступності:

```bash
sudo apt install -y python3-matplotlib
python3 plot_results.py "$LATEST"
```

Якщо є `ERROR.txt`, надішли його вміст і останні 30–50 рядків Terminal. НЕ використовуй часткові дані як завершений експеримент.

## Важлива інтерпретація

Це нешкідлива симуляція мережевих запитів. Сценарій `lateral_chain` **не виконує справжній півот або інфікування**: він перевіряє два окремі ICMP-з'єднання. Метрики TP/FP/TN/FN показують точність розрізнення **чотирьох заданих сценаріїв**, а не точність розпізнавання ransomware в реальному житті.
