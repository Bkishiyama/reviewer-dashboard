"""
flow_monitor.py - os-ken learning switch + per-flow statistics collector.

This is sdn_switch.py extended to poll each switch's flow table on a timer and
append one labelled CSV row per flow. Those rows are the training data for the
Federated Learning client (fl_client.py).

Label every run by setting FLOW_LABEL before you start the controller:
benign baseline run:
FLOW_LABEL=benign PYTHONPATH=$HOME osken-manager --ofp-tcp-listen-port 6653 flow_monitor

attack run (nmap/curl from the attacker host):
FLOW_LABEL=attack PYTHONPATH=$HOME osken-manager --ofp-tcp-listen-port 6653 flow_monitor

Rows are appended to $FLOW_CSV (default ~/flows.csv). Run benign first, then a
separate attack run, so you end up with both classes in the CSV.
"""

import os
import csv
import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls)
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet, ether_types

CSV_PATH = os.path.expanduser(os.environ.get("FLOW_CSV", "~/flows.csv"))
LABEL = os.environ.get("FLOW_LABEL", "benign")
POLL_INTERVAL = int(os.environ.get("FLOW_POLL", "10"))  # seconds
HEADER = ["timestamp", "dpid", "duration", "packets", "bytes", "pps", "bpp", "priority", "label"]


class FlowMonitor(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(FlowMonitor, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        if not os.path.exists(CSV_PATH):
            with open(CSV_PATH, "w", newline="") as f:
                csv.writer(f).writerow(HEADER)
        self.logger.info("flow_monitor: label=%s csv=%s poll=%ss", LABEL, CSV_PATH, POLL_INTERVAL)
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
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    # flow-stats collection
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
                parser = dp.ofproto_parser
                dp.send_msg(parser.OFPFlowStatsRequest(dp))
            hub.sleep(POLL_INTERVAL)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()
        rows = []
        for stat in ev.msg.body:
            if stat.priority == 0:  # skip the table-miss entry
                continue
            dur = stat.duration_sec + stat.duration_nsec / 1e9
            pkts = stat.packet_count
            byts = stat.byte_count
            pps = pkts / dur if dur > 0 else 0.0
            bpp = byts / pkts if pkts > 0 else 0.0
            rows.append([round(now, 3), dpid, round(dur, 3), pkts, byts, round(pps, 3), round(bpp, 3), stat.priority, LABEL])
        if rows:
            with open(CSV_PATH, "a", newline="") as f:
                csv.writer(f).writerows(rows)
            self.logger.info("logged %d flow rows (label=%s) from dpid=%016x", len(rows), LABEL, dpid)
