from kittysploit import *
from lib.post.browser.session import BrowserSessionMixin

class Module(Post, BrowserSessionMixin):

    __info__ = {
        "name": "Execute JavaScript",
        "description": "Execute JavaScript code on browser victim",
        "author": "KittySploit Team",
        "browser": Browser.ALL,
        "platform": Platform.ALL,
        "tags": ["browser", "manage", "post"],
        "session_type": SessionType.BROWSER,
    }   
    
    code = OptString("console.log('Hello from KittySploit!');", "JavaScript code to execute", True)

    def check(self):
        return self.browser_check()

    def run(self):
        """Execute JavaScript code on the target browser session"""
        return self.send_js(self.code)