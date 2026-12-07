# Three-Port Learning Switch

A small Python Ethernet switch. The lab shows where an Ethernet frame goes before the switch learns its destination, after it learns it, and after the entry expires.

## Run the lab

1. Start Docker Desktop or Docker Engine with Linux containers.
2. Clone and build the project.

   ```sh
   git clone https://github.com/brunorios1080/learning-switch.git
   cd learning-switch
   docker build -t learning-switch-lab .
   ```

3. Run the demo.

   ```sh
   mkdir -p rerun
   docker run --rm --network none \
     --cap-drop ALL --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add NET_RAW \
     --mount "type=bind,src=$PWD/rerun,dst=/evidence" \
     learning-switch-lab
   ```

The first ping should time out because the switch is off. The later pings should get replies, and the demo should end with `PASS`. It writes two packet captures and the logs to `rerun/`.

## Read the captures

Open `port-p2.pcap` and `port-p3.pcap` in Wireshark. Compare echo requests with IDs 1001, 1002, and 1003. All three reach p2. Only 1001 and 1003 reach p3.

`switch.py` handles forwarding. `lab.sh` sets up the links and runs the pings. The [report](Report.pdf) and [recorded run](demo/) are included.
