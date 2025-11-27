import socket
import threading
import argparse
import os
from pathlib import Path

def chunked_recv(s):
    #recieve response in chunks until the end of the headers, to save time and memory
    response = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        response += chunk
    return response

#parse a response to find the location of a rediret
def locate_redirect(response, host, port):
    #split the response into lines so we can find the location header
    lines = response.lower().split(b'\r\n')
    for line in lines:
        #find location header and store the redirect location
        if line[:10] == b"location: ":
            location = line[10:].decode("UTF-8")
            #split location so we can seperate host path and port from the url
            #if it gives a full url
            if location[:4] == 'http':
                #split it into max 3 parts [http:]/[]/[test.example.com]/[page.html]
                location_split = location.split('/', 3)
                #avoids an index error in the following line when there is no trailing / for a root directory
                location_split.append("")
                #set the last part of the split as the path e.g. [http:]/[]/[test.example.com]/[page.html] -> page.html
                path = location_split[3]
                #if a port is specified we have to define a host and a port
                if ":" in location_split[2]:
                    #split it into host and port
                    host_and_port = location_split[2].split(":")
                    host = host_and_port[0]
                    #overwrite default port
                    port = int(host_and_port[1])
                else:
                    #set host
                    host = location_split[2]
                    if location[4] == 's':
                        port = 443
                    else:
                        port = 80
            #elif location starts with a '/' then we strip it
            elif location[0] == '/':
                path = location[1:]
            else:
                path = location

            print(f"Redirected to {location}")

            return host, path, port

def fuzz_dir(host, path, port, recursion_count):
    try:
        #create a socket to connect to port
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            #connect to server
            s.connect((host, port))

            path = path.strip("\r").strip("\n")

            #send get request for path
            s.sendall(f"GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            response = chunked_recv(s)

            if not response:
                #maybe i should raise an error here
                return
            #filter response for the HTTP code
            code = int(response.split(b" ")[1])
            #not found code gets filtered out
            if code not in range(400, 500):
                print(f"\n{host}/{path} - {code} - size: {len(response)}")
            #redirect codes we will follow the redirect
            if code in range(300, 400) and recursion_count < MAX_RECURSION:
                #parse response to find where to redirect
                redirect_host, redirect_path, redirect_port = locate_redirect(response, host, port)

                #recursivley follow redirects
                fuzz_dir(redirect_host, redirect_path, redirect_port, recursion_count+1)

            elif recursion_count >= MAX_RECURSION:
                print("Max recusions reached: Stopping")
    #error handling prevents crashing
    except socket.error as err:
        print(f"Error occured while fuzzing dir: {path}└ {err}\n")
    except Exception as err:
        print(f"Error occured while fuzzing dir: {path}\n└ {err}\n")

def main():
    #list to reference each thread
    threads = []
    #start a thread for each port
    for word in WORDLIST:
        t = threading.Thread(target=fuzz_dir, args=[HOST, word, PORT, 0])
        #add threads to a list so we can iterate them later
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    WORDLIST.close()
#take arguments from command flags to define static variables
parser = argparse.ArgumentParser()

parser.add_argument("-u", help="Target URL", required=True)
parser.add_argument("-w", help="Path to wordlist file", required=True)
parser.add_argument("-p", type=int, default=80, help="Port number (default: 80)")
parser.add_argument("-t", type=int, default=3, help="Socket timeout in seconds (default: 3)")
parser.add_argument("-d", type=int, default=2, help="Maximum recursion depth (default: 2)")

#parge arguments
args = parser.parse_args()

#set static variables
HOST = args.u
PORT = args.p
TIMEOUT = args.t
MAX_RECURSION = args.d
WORDLIST = open(args.w)

if __name__ == "__main__":
    main()
