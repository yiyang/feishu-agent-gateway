"""IM channel adapters (Feishu native; extensible to WeCom/DingTalk/Slack)."""

from im_gateway.im.base import ChannelAdapter
from im_gateway.im.feishu.client import FeishuClient
from im_gateway.im.feishu.crypto import FeishuCrypto, SignatureError
from im_gateway.im.feishu.parser import FeishuEventParser

__all__ = ["ChannelAdapter", "FeishuClient", "FeishuCrypto", "FeishuEventParser", "SignatureError"]
