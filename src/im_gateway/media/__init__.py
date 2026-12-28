"""Voice and media pipeline (optional Whisper with graceful degradation)."""

from im_gateway.media.audio import AudioTranscriber, TranscribeError, TranscriptionResult

__all__ = ["AudioTranscriber", "TranscribeError", "TranscriptionResult"]
