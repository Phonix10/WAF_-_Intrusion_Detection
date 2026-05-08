import pandas as pd
import numpy as np
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import RobustScaler, PowerTransformer, LabelEncoder
from sklearn.metrics import classification_report
from sklearn.ensemble import IsolationForest
from xgboost import XGBClassifier

# ================================
# 1. LOAD DATA
# ================================

folder_path = r"C:\Users\uditr\Downloads\archive (2)"
files = [os.path.join(folder_path, f) for f in os.listdir(folder_path) if f.endswith('.csv')]

df_list = []
for file in files:
    print(f"Loading: {os.path.basename(file)}")
    temp = pd.read_csv(file, low_memory=False)
    temp.columns = temp.columns.str.strip()
    df_list.append(temp)

df = pd.concat(df_list, ignore_index=True)

# ================================
# 2. CLEAN DATA
# ================================

df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

df['Label'] = df['Label'].str.strip()
df['Label'] = df['Label'].str.replace('�', '-')

# ================================
# 3. FEATURES
# ================================

features = [
    'Destination Port',
    'Total Length of Fwd Packets',
    'Fwd Packet Length Max',
    'Fwd Packet Length Mean',
    'Bwd Packet Length Std',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Init_Win_bytes_forward',
    'min_seg_size_forward'
]

X = df[features]
y = df['Label']

# Binary labels
y_binary = y.apply(lambda x: 0 if x == 'BENIGN' else 1)

# ================================
# 4. SPLIT (80/20)
# ================================

X_train, X_test, y_train_bin, y_test_bin, y_train_full, y_test_full = train_test_split(
    X, y_binary, y,
    test_size=0.2,
    random_state=42,
    stratify=y_binary
)

# ================================
# 5. PREPROCESSING
# ================================

pt = PowerTransformer(method='yeo-johnson')
scaler = RobustScaler()

X_train_scaled = scaler.fit_transform(pt.fit_transform(X_train))
X_test_scaled = scaler.transform(pt.transform(X_test))

# ================================
# 6. STAGE 1: MAIN DETECTOR (XGBoost)
# ================================

print("\nTraining Main Detector...")

binary_model = XGBClassifier(
    n_estimators=400,
    max_depth=10,
    learning_rate=0.08,
    subsample=0.8,
    colsample_bytree=0.8,
    eval_metric='logloss',
    n_jobs=-1,
    random_state=42
)

binary_model.fit(X_train_scaled, y_train_bin)

y_pred_bin = binary_model.predict(X_test_scaled)

print("\nMAIN DETECTION RESULTS:")
print(classification_report(y_test_bin, y_pred_bin))

# ================================
# 7. STAGE 2: UNKNOWN DETECTION (Isolation Forest)
# ================================

print("\nTraining Unknown Detector...")

# Train on normal only
X_train_normal = X_train_scaled[y_train_bin == 0]

iso_model = IsolationForest(
    n_estimators=200,
    contamination=0.1,
    random_state=42,
    n_jobs=-1
)

iso_model.fit(X_train_normal)

iso_scores = iso_model.decision_function(X_test_scaled)

unknown_pred = (iso_scores < np.percentile(iso_scores, 15)).astype(int)

print("\nUNKNOWN DETECTION RESULTS:")
print(classification_report(y_test_bin, unknown_pred))

# ================================
# 8. STAGE 3: ATTACK CLASSIFIER
# ================================

print("\nTraining Attack Classifier...")

train_attack_idx = y_train_bin == 1
test_attack_idx = y_test_bin == 1

X_train_attack = X_train_scaled[train_attack_idx]
X_test_attack = X_test_scaled[test_attack_idx]

y_train_attack = y_train_full[train_attack_idx]
y_test_attack = y_test_full[test_attack_idx]

# Encode labels
le = LabelEncoder()
y_train_multi = le.fit_transform(y_train_attack)
y_test_multi = le.transform(y_test_attack)

attack_model = XGBClassifier(
    n_estimators=500,
    max_depth=12,
    learning_rate=0.05,
    eval_metric='mlogloss',
    n_jobs=-1,
    random_state=42
)

attack_model.fit(X_train_attack, y_train_multi)

y_pred_multi = attack_model.predict(X_test_attack)

print("\nATTACK CLASSIFICATION RESULTS:")
print(classification_report(y_test_multi, y_pred_multi, target_names=le.classes_))

# ================================
# 9. SAVE MODELS
# ================================

joblib.dump(binary_model, "main_detector.pkl")
joblib.dump(iso_model, "unknown_detector.pkl")
joblib.dump(attack_model, "attack_classifier.pkl")
joblib.dump(pt, "power_transform.pkl")
joblib.dump(scaler, "scaler.pkl")
joblib.dump(le, "label_encoder.pkl")

print("\n✅ FULL IDS SYSTEM READY!")