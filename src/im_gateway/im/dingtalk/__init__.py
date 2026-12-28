"""DingTalk adapter package."""

from im_gateway.im.dingtalk.client import DingTalkClient, sign_dingtalk, verify_dingtalk

__all__ = ["DingTalkClient", "sign_dingtalk", "verify_dingtalk"]
