# Datasets

The datasets are not included in the repository: together they exceed 2 GB, and their distribution terms are set by their owners. Download the files from the official pages and place them in this folder.

## CICIDS2017 (experiment E6)

- Page: https://www.unb.ca/cic/datasets/ids-2017.html
- Required archive: `GeneratedLabelledFlows` (folder `TrafficLabelling`).
- Experiment E6 uses one file: `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (288,602 records, 36 of them labelled Infiltration).
- SHA-256 of the file used for the results: `d74238e054023c8bd4d8056650463cadb25c100fb0e26ebd4272c07b5c022c4b`.

Location: `data/cicids2017/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`.

Run from the repository root:

```bash
cd src/e6_cicids2017_temporal
python3 research_experiment.py \
  --input ../../data/cicids2017/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv \
  --output results_local
```

## LANL 2015 (experiments E7 and E8)

- Page: https://csr.lanl.gov/data/cyber1/ (before downloading, the page asks for an e-mail address and the intended use).
- Required files: `flows.txt.gz` (about 1.1 GB compressed) and `redteam.txt.gz`. There is no need to decompress `flows.txt.gz`.

Location: `data/lanl2015/flows.txt.gz` and `data/lanl2015/redteam.txt.gz`.

Run from the repository root (the run that produced `results/e7_lanl2015` covered 2 hours of events):

```bash
cd src/e4_e7_e8_mininet_tcp_lanl
python3 lanl_pipeline.py \
  --redteam ../../data/lanl2015/redteam.txt.gz \
  --flows ../../data/lanl2015/flows.txt.gz \
  --hours 2 --window 30 --lookback 60 \
  --targets 3 --max-hops 3 \
  --output results_lanl_local
```

The Open vSwitch replay (E8) is run only in an isolated virtual machine with Mininet. The parameters are described in `src/e4_e7_e8_mininet_tcp_lanl/README_LANL_UA.md` (in Ukrainian).
