from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

class TrafficFeatures(BaseModel):
    Destination_Port: int = Field(..., alias="Destination Port")
    Total_Length_of_Fwd_Packets: float = Field(..., alias="Total Length of Fwd Packets")
    Fwd_Packet_Length_Max: float = Field(..., alias="Fwd Packet Length Max")
    Fwd_Packet_Length_Mean: float = Field(..., alias="Fwd Packet Length Mean")
    Bwd_Packet_Length_Std: float = Field(..., alias="Bwd Packet Length Std")
    Flow_Bytes_s: float = Field(..., alias="Flow Bytes/s")
    Flow_Packets_s: float = Field(..., alias="Flow Packets/s")
    Init_Win_bytes_forward: int = Field(..., alias="Init_Win_bytes_forward")
    min_seg_size_forward: int = Field(..., alias="min_seg_size_forward")

    def to_feature_list(self) -> List[float]:
        return [
            float(self.Destination_Port),
            float(self.Total_Length_of_Fwd_Packets),
            float(self.Fwd_Packet_Length_Max),
            float(self.Fwd_Packet_Length_Mean),
            float(self.Bwd_Packet_Length_Std),
            float(self.Flow_Bytes_s),
            float(self.Flow_Packets_s),
            float(self.Init_Win_bytes_forward),
            float(self.min_seg_size_forward),
        ]

class PredictionResponse(BaseModel):
    status: str
    confidence: Optional[float] = None
    unknown: bool = False
    attack_type: Optional[str] = None
    temporary_rule_generated: Optional[bool] = None

class BatchPredictionResponse(BaseModel):
    predictions: List[PredictionResponse]

class HealthResponse(BaseModel):
    status: str
    models_loaded: bool

class MetricsResponse(BaseModel):
    total_requests: int
    attack_count: int
    benign_count: int
    unknown_attacks: int
    detection_rate: float
    false_positive_rate: float
