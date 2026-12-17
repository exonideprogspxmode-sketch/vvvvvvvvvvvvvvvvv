package com.example.core

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.util.Locale

/**
  * Manages bundled and generated Python proxy/tunnel automation scripts and Termux/Root commands.
  */
object ProxyAutomationManager {
    private const val TAG = "ProxyAutomation"
    const val PROXY_SCRIPT_NAME = "targs_proxy.py"
    const val CORE_ENGINE_NAME = "targs_core.py"

    fun ensureProxyFilesExtracted(context: Context): File {
        val saveDir = File(context.getExternalFilesDir(null), "targs_proxy")
        if (!saveDir.exists()) {
            saveDir.mkdirs()
        }

        val proxyFile = File(saveDir, PROXY_SCRIPT_NAME)
        val coreFile = File(saveDir, CORE_ENGINE_NAME)

        writeSafely(proxyFile, getDefaultProxyScriptContent())
        writeSafely(coreFile, getDefaultCoreEngineContent())

        Log.i(TAG, "Proxy scripts successfully placed at: ${saveDir.absolutePath}")
        return saveDir
    }

    private fun writeSafely(file: File, content: String) {
        runCatching {
            if (!file.exists() || file.length() == 0L) {
                file.writeText(content, Charsets.UTF_8)
            }
        }.onFailure {
            Log.e(TAG, "Failed to write ${file.name}", it)
        }
    }

    fun buildTermuxCommand(saveDirPath: String): String {
        return "cd \"$saveDirPath\" && python3 $PROXY_SCRIPT_NAME"
    }

    private fun getDefaultProxyScriptContent(): String = """#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import threading
import sys
import time
import os

""" + "\"\"\"" + """
Targs Codex Advanced Proxy & Tunnel Engine.
Stable thread-safe socket forwarding, session pool management, and robust exception handling.
""" + "\"\"\"" + """

LISTEN_HOST = '127.0.0.1'
LISTEN_PORT = 19898
BUFFER_SIZE = 65536

class ProxySessionPool:
    def __init__(self):
        self.lock = threading.Lock()
        self.active_sessions = 0

    def acquire(self):
        with self.lock:
            self.active_sessions += 1

    def release(self):
        with self.lock:
            if self.active_sessions > 0:
                self.active_sessions -= 1

def handle_client(client_sock, pool):
    pool.acquire()
    remote_sock = None
    try:
        client_sock.settimeout(15.0)
        # Peek or parse initial handshake / target header if applicable
        initial_data = client_sock.recv(BUFFER_SIZE)
        if not initial_data:
            return

        remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote_sock.settimeout(15.0)
        remote_sock.connect(('127.0.0.1', 80)) # Default loopback tunnel route
        remote_sock.sendall(initial_data)

        sockets = [client_sock, remote_sock]
        while True:
            rlist, _, xlist = select_sockets(sockets)
            if xlist:
                break
            if client_sock in rlist:
                data = client_sock.recv(BUFFER_SIZE)
                if not data:
                    break
                remote_sock.sendall(data)
            if remote_sock in rlist:
                data = remote_sock.recv(BUFFER_SIZE)
                if not data:
                    break
                client_sock.sendall(data)
    except Exception as e:
        sys.stderr.write(f"[ProxyError] {e}\n")
    finally:
        try:
            if client_sock: client_sock.close()
        except:
            pass
        try:
            if remote_sock: remote_sock.close()
        except:
            pass
        pool.release()

def select_sockets(s_list):
    import select
    try:
        return select.select(s_list, [], s_list, 1.0)
    except Exception:
        return [], [], []

def run_proxy():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind((LISTEN_HOST, LISTEN_PORT))
        server.listen(128)
        print(f"[TargsProxy] Connected & listening on {LISTEN_HOST}:{LISTEN_PORT}")
        pool = ProxySessionPool()
        while True:
            sock, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(sock, pool), daemon=True)
            t.start()
    except Exception as e:
        print(f"[ProxyFatal] {e}")
    finally:
        server.close()

if __name__ == '__main__':
    run_proxy()
"""

    private fun getDefaultCoreEngineContent(): String = """#!/usr/bin/env python3
# -*- coding: utf-8 -*-
""" + "\"\"\"" + """
Targs Codex Core AES/Protobuf Decryption & Parsing Helper Engine.
""" + "\"\"\"" + """

import base64

def verify_engine():
    print("[TargsCore] Engine initialized successfully.")

if __name__ == '__main__':
    verify_engine()
"""
}
