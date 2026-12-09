# Step 3: training/testing on the public RanSMAP dataset

RanSMAP (Hirano et al., cited on slide 5) provides storage- and memory-access patterns recorded while
real ransomware families and benign applications ran. It was not reachable from the build environment
(GitHub/Zenodo blocked, and the full set is very large), so this step must be done on your machine.

How to do it:
1. Download the dataset and read its README for the exact column names/format.
2. Choose the columns that correspond to our features (write operation counts, bytes written,
   entropy of written data, etc.). Features that RanSMAP does not have can be dropped for this experiment.
3. Train/test a RandomForest on it with a **train/test split by ransomware family** (all windows of a family
   in one side) - that is the honest generalisation test.
4. Report it as a separate experiment next to the simulator results in the evaluation chapter.
Send me the dataset header (first 3 rows) and I will write the loader + evaluation script for you.
