import sys

logFilePath = sys.argv[1]
outputFilePath = sys.argv[2]

#{Hostname: (exNum:count,exNum:count,...)}
logs = {}

logFile = open(logFilePath,"r")
lines = logFile.readlines()

for i in range(len(lines)):
    line = lines[i].strip()
    lineParts = line.split(" ")
    hostname= lineParts[4]
    
    messageID = lineParts[6]
    messageID = messageID[1:-1]
    
    messageCheck1 = messageID[:7]
    messageCheck2 = int(messageID[6:])
    
    if messageCheck1 == "ASA-4-4" and messageCheck2 >=400000 and messageCheck2 <=400051:
        if logs.get(hostname) is None:
            logs[hostname] = {}
            logs[hostname][messageID] = 1
            continue
        else:
            if logs[hostname].get(messageID) is None:
                logs[hostname][messageID] = 1
            else:
                logs[hostname][messageID] += 1

sortedLogKeys = sorted(logs)

analyzer2DArr = []
for hostname in logs:
    tempArr = []
    for i in range(0,52):
        index = str(i)
        
        if i < 10:
            index ="0" + index
        #print("ASA-4-4000"+index)
        
        if logs[hostname].get("ASA-4-4000"+index) is None:
                tempArr.append(0)
        else:
            tempArr.append(logs[hostname]["ASA-4-4000"+index])       
    analyzer2DArr.append(tempArr)

listableAsasList =[]

for j in range(len(analyzer2DArr[0])):
    for i in range(len(analyzer2DArr)):
        if analyzer2DArr[i][j] != 0:
            listableAsasList.append(j)
            break

printoutString = ""
headers = "hostname\ttotal\t"

for num in listableAsasList:
    strNum = str(num)
    if num <10:
        strNum = "0" + strNum
    
    headers += "ASA-4-4000" + strNum + "\t"
headers = headers.strip() + "\n"

sumLogs = {}
for hostname in sortedLogKeys:
    sum = 0
    for messageID in logs[hostname]:
        num = int(logs[hostname][messageID])
        sum+=num
    sumLogs[hostname] = sum


infoBodyString = headers
while len(sumLogs) > 0:
    currentHostname = ""
    max = -1
    for hostname in sumLogs:
        sum = sumLogs[hostname]
        if sum > max:
            max = sum
            currentHostname = hostname
    sumLogs.pop(currentHostname)
    
    tempString = currentHostname + "\t" + str(max) + "\t"
    
    for i in range(len(listableAsasList)):
        num = listableAsasList[i]
        strNum = str(num)
        if num < 10:
            strNum = "0" + strNum
        asaNum = "ASA-4-4000" + strNum
        
        val = "0"
        if not (logs[currentHostname].get(asaNum) is None):
            val = str(logs[currentHostname][asaNum])
        
        tempString += val + "\t"
    
    infoBodyString+=tempString.strip() + "\n"
infoBodyString = infoBodyString.strip()

outputFile = open(outputFilePath,"w")
outputFile.writelines(infoBodyString)
outputFile.close()