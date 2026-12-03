from vpp_interface import VppInterface


class VppTAPInterface(VppInterface):
    @property
    def tap_id(self):
        """TAP id"""
        return self._tap_id

    def __init__(self, test, tap_id=0xFFFFFFFF, mac_addr=None, host_namespace=None):
        self._test = test
        self._tap_id = tap_id
        self._mac_addr = mac_addr
        self._host_namespace = host_namespace

    def get_vpp_dump(self):
        dump = self._test.vapi.sw_interface_tap_v2_dump(sw_if_index=self.sw_if_index)
        return dump

    def add_vpp_config(self):
        reply = self._test.vapi.tap_create_v2(
            id=self._tap_id,
            use_random_mac=bool(self._mac_addr),
            mac_address=self._mac_addr,
            host_namespace_set=self._host_namespace is not None,
            host_namespace=self._host_namespace or "",
        )
        self.set_sw_if_index(reply.sw_if_index)
        self._test.registry.register(self, self.test.logger)

    def remove_vpp_config(self):
        self._test.vapi.tap_delete_v2(sw_if_index=self.sw_if_index)

    def query_vpp_config(self):
        dump = self.get_vpp_dump()
        return bool(dump)

    def object_id(self):
        return "tap-%s" % self._tap_id
