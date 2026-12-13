"""
defender.py - os-ken controller that detects ARTEX-like flows and combats them
by installing an OpenFlow drop rule on the offending host pair.

It is the learning switch + flow-stats poller, plus a classifier: every poll it
scores each flow with the model from train_model.py and, when a flow is predicted
attack above the saved threshold, pushes a high-priority drop FlowMod matching
that flow's source/destination MAC. That is the detection -> mitigation loop.

Run (model must exist first; see train_model.py):
ARTEX_MODEL=~/artex_model.joblib PYTHONPATH=$HOME osken-manager --ofp-tcp-listen-port 6653 defender

Deps (system python, same env os-ken runs in):
sudo apt install -y python3-sklearn python3-joblib python3-numpy

NOTE: dropping by MAC pair blocks ALL traffic between those two hosts, benign
included - that is the intended "contain the attacker" response for this lab.
"""

import os
import time

import numpy as np
import joblib

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls)
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, ether_types

MODEL_PATH = os.path.expanduser(os.environ.get("ARTEX_MODEL", "~/artex_model.joblib"))
POLL_INTERVAL = int(os.environ.get("FLOW_POLL", "10"))
DROP_PRIORITY = 100  # above the learning-switch flows (priority 1)


class Defender(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(Defender, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.blocked = set()  # (dpid, src, dst) already dropped
        bundle = joblib.load(MODEL_PATH)
        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.features = bundle["features"]
        self.threshold = bundle.get("threshold", 0.5)
        self.logger.info("defender: loaded model %s (threshold=%.2f)", MODEL_PATH, self.threshold)
        self.monitor_thread = hub.spawn(self._monitor)

    # learning switch
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        self.logger.info("switch %016x connected", datapath.id)

    def add_flow(self, datapath, priority, match, actions, buffer_id=None):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        if buffer_id:
            mod = parser.OFPFlowMod(datapath=datapath, buffer_id=buffer_id, priority=priority, match=match, instructions=inst)
        else:
            mod = parser.OFPFlowMod(datapath=datapath, priority=priority, match=match, instructions=inst)
        datapath.send_msg(mod)

    def install_drop(self, datapath, src, dst):
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_src=src, eth_dst=dst)
        # a FlowMod with no instructions = drop every matching packet
        mod = parser.OFPFlowMod(datapath=datapath, priority=DROP_PRIORITY, match=match, instructions=[])
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        dst, src, dpid = eth.dst, eth.src, datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port
        out_port = self.mac_to_port[dpid].get(dst, ofproto.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                self.add_flow(datapath, 1, match, actions, msg.buffer_id)
                return
            self.add_flow(datapath, 1, match, actions)
        data = msg.data if msg.buffer_id == ofproto.OFP_NO_BUFFER else None
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # detect and mitigate
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
            del self.datapaths[dp.id]

    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(dp))
            hub.sleep(POLL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        dp = ev.msg.datapath
        dpid = dp.id
        for stat in ev.msg.body:
            if stat.priority == 0 or stat.priority >= DROP_PRIORITY:
                continue  # skip table-miss and our own drop rules
            dur = stat.duration_sec + stat.duration_nsec / 1e9
            pkts, byts = stat.packet_count, stat.byte_count
            pps = pkts / dur if dur > 0 else 0.0
            bpp = byts / pkts if pkts > 0 else 0.0
            feat = {"duration": dur, "packets": pkts, "bytes": byts,
                    "pps": pps, "bpp": bpp, "priority": stat.priority}
            x = np.array([[feat[f] for f in self.features]], dtype=float)
            prob = float(self.model.predict_proba(self.scaler.transform(x))[0, 1])
            if prob < self.threshold:
                continue
            src = stat.match.get("eth_src")
            dst = stat.match.get("eth_dst")
            if not src or not dst:
                continue
            key = (dpid, src, dst)
            if key in self.blocked:
                continue
            self.blocked.add(key)
            self.install_drop(dp, src, dst)
            self.logger.warning("ARTEX DETECTED p=%.2f on dpid=%016x %s->%s "
                                "(pps=%.1f bpp=%.1f) -> DROP rule installed",
                                prob, dpid, src, dst, pps, bpp)
