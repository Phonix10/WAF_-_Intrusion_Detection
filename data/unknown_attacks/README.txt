This folder stores unknown/suspicious traffic samples captured during live inference.

Every time the IDS flags a sample as UNKNOWN_ATTACK, the raw feature vector
(along with metadata such as timestamp, binary prediction, IsolationForest score,
and classifier confidence) is appended to:

    unknown_attacks.csv

Use this file to:
  - Analyse zero-day / novel attack patterns
  - Retrain models with newly discovered attack types
  - Feed into active-learning pipelines
