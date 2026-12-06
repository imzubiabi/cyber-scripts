import scapy.all as scapy
import argparse



def cli_command ():

    cli = argparse.ArgumentParser()
    cli.add_argument("-ip",dest="ip",help = "Target IP")
    args = cli.parse_args()
    args = args.ip
    return args

def scan (ip):
    arp_request = scapy.ARP(pdst = ip)
    broadcast = scapy.Ether(dst = "ff:ff:ff:ff:ff:ff")
    
    arp_broadcast = broadcast/arp_request
    ans_li= scapy.srp(arp_broadcast,verbose = False,timeout = 1)[0]
    client_info = []
    for i in ans_li:
        #in scapy the send or the srp which sends a combined packet returns a tuple so in the tuple at index [0] is the request and at [1] is the reply 

        client_dict = {"IP":i[1].psrc,"MAC":i[1].hwsrc} # that is why we are returning the reply and to return that we are picking out the index [1] which has the reply basically
        client_info.append(client_dict)
    
    return client_info


def print_results(info_list):
    print("IP\t\t\tMAC ADDRESS\n------------------------------")
    for i in info_list:
        print(i)



args = cli_command()

results = scan(args)

print_results(results)

