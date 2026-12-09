# AI-Powered Ransomware Detection & Prevention (ITA1427, Team 9)

pip install -r requirements.txt

## Pipeline
1. python collect_dataset.py 5 base       # benign + simulated ransomware (renames files)
2. python collect_dataset.py 5 inplace    # variant: encrypts in place, no rename
3. python train.py                        # Random Forest + Decision Tree -> models/
4. streamlit run dashboard.py             # dashboard (reads data/guard.db)
5. python run_live.py <folder> 30 [--dry-run]   # live monitor + auto response

## Safe live demo
python -c "from simulator.sandbox import make_sandbox; make_sandbox('sandbox_live',150)"
python run_live.py sandbox_live 30 &
python -m simulator.ransomware_sim sandbox_live --speed slow --inplace
(--decrypt restores files; simulators refuse to run outside a folder with a .SANDBOX_OK marker)

Modules: guard/monitor.py (M1) | guard/detector.py, train.py (M2) | guard/response.py, alerts.py, dashboard.py (M3)

## Evaluation (see docs/EVALUATION_REPORT.md)
python collect_dataset.py 4 base ; python collect_dataset.py 4 inplace   # training data
python collect_eval.py 3 a ; python collect_eval.py 3 b                  # unseen attacks / heavy benign
python evaluate.py                                                       # metrics, charts, final models
python eval_response.py 3                                                # live damage / time-to-kill
docs/REAL_SAMPLE_PROTOCOL.md  and  docs/EXTERNAL_DATASET.md             # steps 4 and 3 (run on your side)

## Dashboard (RansomGuard)
pip install -r requirements.txt
streamlit run dashboard.py
Tabs: Live monitor | Incidents | Model and evaluation | Demo lab | About
Demo lab runs a complete safe demo from the browser: create sandbox -> start guard -> run normal workload
-> launch simulated attack -> watch Live monitor and Incidents. (The guard is started from the dashboard,
so you do not need a second terminal.) Run from inside this folder.

## If something does not work on your computer
python diagnose.py        # checks events -> model -> detection -> process lookup -> termination, and tells you which stage failed
python diagnose.py rename # try another attack style
